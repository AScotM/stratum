// SPDX-License-Identifier: GPL-3.0-only
// Stratum: read-only Linux physical memory intelligence.
package main

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const version = "1.0.0"

type Zone struct {
	Node          int                 `json:"node"`
	Name          string              `json:"name"`
	Blocks        []uint64            `json:"blocks_by_order"`
	FreePages     uint64              `json:"free_pages"`
	EligiblePages uint64              `json:"eligible_pages"`
	Fragmentation *float64            `json:"fragmentation_percent"`
	Watermarks    map[string]uint64   `json:"zone_counters,omitempty"`
	Migration     map[string][]uint64 `json:"migration_blocks,omitempty"`
}
type Snapshot struct {
	Version     string            `json:"version"`
	Time        time.Time         `json:"time"`
	BootID      string            `json:"boot_id"`
	PageSize    int               `json:"page_size"`
	TargetOrder int               `json:"target_order"`
	Zones       []Zone            `json:"zones"`
	Memory      map[string]uint64 `json:"memory_kib"`
	VMStat      map[string]uint64 `json:"vmstat"`
	THP         map[string]string `json:"thp"`
	Warnings    []string          `json:"warnings"`
}

func parseBuddy(r io.Reader, target int) ([]Zone, error) {
	if target < 0 || target > 30 {
		return nil, fmt.Errorf("invalid target order")
	}
	zones := []Zone{}
	s := bufio.NewScanner(r)
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) == 0 {
			continue
		}
		if len(f) < 5 || f[0] != "Node" || f[2] != "zone" || len(f) > 35 {
			return nil, fmt.Errorf("invalid buddyinfo row")
		}
		node, e := strconv.Atoi(strings.TrimSuffix(f[1], ","))
		if e != nil || node < 0 {
			return nil, fmt.Errorf("invalid node")
		}
		z := Zone{Node: node, Name: f[3]}
		for i, v := range f[4:] {
			n, e := strconv.ParseUint(v, 10, 64)
			if e != nil || n > (^uint64(0)>>i) {
				return nil, fmt.Errorf("invalid block count")
			}
			p := n << i
			if p > ^uint64(0)-z.FreePages {
				return nil, fmt.Errorf("page count overflow")
			}
			z.Blocks = append(z.Blocks, n)
			z.FreePages += p
			if i >= target {
				z.EligiblePages += p
			}
		}
		if z.FreePages > 0 {
			v := 100 * (1 - float64(z.EligiblePages)/float64(z.FreePages))
			z.Fragmentation = &v
		}
		zones = append(zones, z)
	}
	if e := s.Err(); e != nil {
		return nil, e
	}
	if len(zones) == 0 {
		return nil, fmt.Errorf("empty buddyinfo")
	}
	return zones, nil
}

func counters(path string) (map[string]uint64, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	m := map[string]uint64{}
	s := bufio.NewScanner(f)
	for s.Scan() {
		a := strings.Fields(s.Text())
		if len(a) < 2 {
			continue
		}
		n, e := strconv.ParseUint(a[1], 10, 64)
		if e == nil {
			m[strings.TrimSuffix(a[0], ":")] = n
		}
	}
	return m, s.Err()
}
func zoneIndex(z []Zone, node int, name string) int {
	for i, v := range z {
		if v.Node == node && v.Name == name {
			return i
		}
	}
	return -1
}
func readZones(path string, z []Zone) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	idx := -1
	for s.Scan() {
		a := strings.Fields(s.Text())
		if len(a) < 2 {
			continue
		}
		if len(a) >= 4 && a[0] == "Node" && a[2] == "zone" {
			n, e := strconv.Atoi(strings.TrimSuffix(a[1], ","))
			idx = -1
			if e == nil {
				idx = zoneIndex(z, n, a[3])
			}
			continue
		}
		if idx < 0 {
			continue
		}
		key := a[0]
		value := a[1]
		if len(a) >= 3 && key == "pages" && value == "free" {
			key = "free"
			value = a[2]
		}
		switch key {
		case "free", "min", "low", "high", "managed", "present", "spanned", "protection":
		default:
			continue
		}
		n, e := strconv.ParseUint(value, 10, 64)
		if e == nil {
			if z[idx].Watermarks == nil {
				z[idx].Watermarks = map[string]uint64{}
			}
			z[idx].Watermarks[key] = n
		}
	}
	return s.Err()
}
func readMigration(path string, z []Zone) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		a := strings.Fields(s.Text())
		if len(a) < 7 || a[0] != "Node" || a[2] != "zone" || a[4] != "type" {
			continue
		}
		n, e := strconv.Atoi(strings.TrimSuffix(a[1], ","))
		if e != nil {
			continue
		}
		i := zoneIndex(z, n, strings.TrimSuffix(a[3], ","))
		if i < 0 {
			continue
		}
		counts := []uint64{}
		for _, v := range a[6:] {
			if strings.HasPrefix(v, ">") {
				counts = nil
				break
			}
			x, e := strconv.ParseUint(v, 10, 64)
			if e != nil {
				counts = nil
				break
			}
			counts = append(counts, x)
		}
		if counts != nil {
			if z[i].Migration == nil {
				z[i].Migration = map[string][]uint64{}
			}
			z[i].Migration[a[5]] = counts
		}
	}
	return s.Err()
}
func collect(proc, sys string, order int) (Snapshot, error) {
	s := Snapshot{Version: version, Time: time.Now().UTC(), PageSize: os.Getpagesize(), TargetOrder: order, THP: map[string]string{}, Warnings: []string{}}
	f, e := os.Open(filepath.Join(proc, "buddyinfo"))
	if e != nil {
		return s, e
	}
	s.Zones, e = parseBuddy(f, order)
	f.Close()
	if e != nil {
		return s, e
	}
	warn := func(name string, e error) {
		if e != nil {
			s.Warnings = append(s.Warnings, name+": "+e.Error())
		}
	}
	s.Memory, e = counters(filepath.Join(proc, "meminfo"))
	warn("meminfo", e)
	s.VMStat, e = counters(filepath.Join(proc, "vmstat"))
	warn("vmstat", e)
	warn("zoneinfo", readZones(filepath.Join(proc, "zoneinfo"), s.Zones))
	warn("pagetypeinfo", readMigration(filepath.Join(proc, "pagetypeinfo"), s.Zones))
	b, e := os.ReadFile(filepath.Join(proc, "sys/kernel/random/boot_id"))
	warn("boot ID", e)
	s.BootID = strings.TrimSpace(string(b))
	for _, k := range []string{"enabled", "defrag", "hpage_pmd_size"} {
		b, e := os.ReadFile(filepath.Join(sys, "kernel/mm/transparent_hugepage", k))
		if e == nil {
			s.THP[k] = strings.TrimSpace(string(b))
		} else {
			warn("THP "+k, e)
		}
	}
	return s, nil
}
func atomicJSON(path string, v any) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".stratum-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if e = enc.Encode(v); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}
func load(path string) (Snapshot, error) {
	var s Snapshot
	f, e := os.Open(path)
	if e != nil {
		return s, e
	}
	defer f.Close()
	e = json.NewDecoder(io.LimitReader(f, 32<<20)).Decode(&s)
	if e == nil && (s.Version != version || s.PageSize <= 0 || len(s.Zones) == 0) {
		e = fmt.Errorf("incompatible baseline")
	}
	return s, e
}
func compare(old, now Snapshot) {
	if old.BootID == "" || old.BootID != now.BootID || old.PageSize != now.PageSize || old.TargetOrder != now.TargetOrder {
		fmt.Println("Baseline incompatible: boot, page size or target order differs")
		return
	}
	fmt.Println("BASELINE DRIFT (free pages)")
	for _, z := range now.Zones {
		i := zoneIndex(old.Zones, z.Node, z.Name)
		if i < 0 {
			fmt.Printf("Node %d %s: new zone\n", z.Node, z.Name)
			continue
		}
		fmt.Printf("Node %d %-10s %d -> %d\n", z.Node, z.Name, old.Zones[i].FreePages, z.FreePages)
	}
	for _, z := range old.Zones {
		if zoneIndex(now.Zones, z.Node, z.Name) < 0 {
			fmt.Printf("Node %d %s: removed zone\n", z.Node, z.Name)
		}
	}
}
func bar(n, max uint64) string {
	if max == 0 {
		return ""
	}
	return strings.Repeat("█", int(32*float64(n)/float64(max)))
}
func render(s Snapshot, detail, compaction, numa, color bool) {
	accent, reset := "", ""
	if color {
		accent = "\x1b[38;5;117m"
		reset = "\x1b[0m"
	}
	fmt.Printf("%sS T R A T U M  %s%s\nPhysical memory intelligence | %s\n", accent, version, reset, s.Time.Local().Format(time.RFC3339))
	fmt.Printf("Page size: %d B | Target order: %d | RAM: %.2f GiB\n", s.PageSize, s.TargetOrder, float64(s.Memory["MemTotal"])/(1024*1024))
	nodes := map[int]uint64{}
	for _, z := range s.Zones {
		nodes[z.Node] += z.FreePages
		frag := "n/a"
		if z.Fragmentation != nil {
			frag = fmt.Sprintf("%.1f%%", *z.Fragmentation)
		}
		fmt.Printf("\n%sNode %d / %s%s  free=%d pages  fragmentation=%s\n", accent, z.Node, z.Name, reset, z.FreePages, frag)
		if detail {
			var max uint64
			for _, n := range z.Blocks {
				if n > max {
					max = n
				}
			}
			for i, n := range z.Blocks {
				fmt.Printf("  order %2d %10d %s%s%s\n", i, n, accent, bar(n, max), reset)
			}
			fmt.Printf("  watermarks: %v\n", z.Watermarks)
			keys := []string{}
			for k := range z.Migration {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Printf("  %-14s %v\n", k, z.Migration[k])
			}
		}
	}
	if numa {
		fmt.Println("\nNUMA FREE PAGES")
		keys := []int{}
		for k := range nodes {
			keys = append(keys, k)
		}
		sort.Ints(keys)
		for _, k := range keys {
			fmt.Printf("  node %d: %d\n", k, nodes[k])
		}
	}
	if compaction {
		fmt.Println("\nCOMPACTION / RECLAIM / THP (cumulative counters)")
		keys := []string{}
		for k := range s.VMStat {
			if strings.HasPrefix(k, "compact_") || strings.HasPrefix(k, "pgscan_") || strings.HasPrefix(k, "pgsteal_") || strings.HasPrefix(k, "thp_") {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Printf("  %-36s %d\n", k, s.VMStat[k])
		}
		fmt.Printf("THP settings: %v\n", s.THP)
	}
	for _, w := range s.Warnings {
		fmt.Fprintln(os.Stderr, "Warning:", w)
	}
}
func writeCSV(w io.Writer, s Snapshot) error {
	c := csv.NewWriter(w)
	if e := c.Write([]string{"node", "zone", "order", "blocks", "page_size"}); e != nil {
		return e
	}
	for _, z := range s.Zones {
		for i, n := range z.Blocks {
			if e := c.Write([]string{strconv.Itoa(z.Node), z.Name, strconv.Itoa(i), strconv.FormatUint(n, 10), strconv.Itoa(s.PageSize)}); e != nil {
				return e
			}
		}
	}
	c.Flush()
	return c.Error()
}
func run() error {
	proc := flag.String("proc", "/proc", "procfs root")
	sys := flag.String("sys", "/sys", "sysfs root")
	order := flag.Int("order", 9, "target allocation order")
	dashboard := flag.Bool("dashboard", false, "detailed dashboard")
	frag := flag.Bool("fragmentation", false, "allocator distribution")
	numa := flag.Bool("numa", false, "NUMA totals")
	compact := flag.Bool("compaction", false, "compaction and THP counters")
	watch := flag.Duration("watch", 0, "refresh interval")
	format := flag.String("format", "text", "text, json or csv")
	baseline := flag.String("baseline", "", "save snapshot")
	comparison := flag.String("compare", "", "compare snapshot")
	noColor := flag.Bool("no-color", false, "disable ANSI colors")
	ver := flag.Bool("version", false, "show version")
	flag.Parse()
	if *ver {
		fmt.Println(version)
		return nil
	}
	if *order < 0 || *order > 30 || *watch < 0 || (*watch > 0 && *watch < 100*time.Millisecond) {
		return fmt.Errorf("invalid order or interval")
	}
	if *format != "text" && *format != "json" && *format != "csv" {
		return fmt.Errorf("invalid format")
	}
	if *watch > 0 && (*format == "csv" || *baseline != "") {
		return fmt.Errorf("watch does not support CSV or baseline writes")
	}
	if *comparison != "" && *format != "text" {
		return fmt.Errorf("comparison requires text format")
	}
	var old Snapshot
	var e error
	if *comparison != "" {
		old, e = load(*comparison)
		if e != nil {
			return e
		}
	}
	st, _ := os.Stdout.Stat()
	color := !*noColor && os.Getenv("NO_COLOR") == "" && st != nil && st.Mode()&os.ModeCharDevice != 0
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	for {
		s, e := collect(*proc, *sys, *order)
		if e != nil {
			return e
		}
		if *baseline != "" {
			if e = atomicJSON(*baseline, s); e != nil {
				return e
			}
		}
		switch *format {
		case "json":
			e = json.NewEncoder(os.Stdout).Encode(s)
		case "csv":
			e = writeCSV(os.Stdout, s)
		default:
			if *watch > 0 && color {
				fmt.Print("\x1b[H\x1b[2J")
			}
			render(s, *dashboard || *frag, *dashboard || *compact, *dashboard || *numa, color)
			if *comparison != "" {
				compare(old, s)
			}
		}
		if e != nil {
			return e
		}
		if *watch == 0 {
			return nil
		}
		t := time.NewTimer(*watch)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
	}
}
func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "stratum:", e)
		os.Exit(1)
	}
}
