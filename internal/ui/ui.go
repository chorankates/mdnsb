// Package ui is the terminal interface: a collapsible tree of services on the
// left and details for the selected node on the right.
package ui

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/gdamore/tcell/v2"

	"github.com/chorankates/mdnsb/internal/mdns"
	"github.com/chorankates/mdnsb/internal/tree"
)

// Source is what the UI needs from the mDNS browser.
type Source interface {
	Services() []mdns.Service
	Updates() <-chan struct{}
	TypeCount() int
	Refresh()
}

type row struct {
	group *tree.Group
	svc   *mdns.Service // nil for a group row
	key   string
}

type app struct {
	s   tcell.Screen
	src Source

	by        tree.GroupBy
	family    tree.Family
	filter    string
	editing   bool
	expandAll bool
	expanded  map[string]bool // explicit per-group overrides of the default

	groups   []tree.Group
	rows     []row
	services int // distinct services after filtering

	sel, top  int
	selKey    string
	moved     bool // the user has navigated; until then the cursor stays at the top
	detailTop int
	detailMax int

	// layout, recomputed on every draw
	w, h, treeW, bodyH int
}

var (
	stDefault = tcell.StyleDefault
	stDim     = tcell.StyleDefault.Dim(true)
	stBold    = tcell.StyleDefault.Bold(true)
	stSel     = tcell.StyleDefault.Reverse(true)
	stBar     = tcell.StyleDefault.Reverse(true)
	stAccent  = tcell.StyleDefault.Foreground(tcell.ColorTeal)
	stTitle   = tcell.StyleDefault.Foreground(tcell.ColorTeal).Bold(true)
	stGone    = tcell.StyleDefault.Foreground(tcell.ColorGray) // said goodbye
)

// Run shows the UI until the user quits or ctx is cancelled.
func Run(ctx context.Context, src Source, by tree.GroupBy) error {
	s, err := tcell.NewScreen()
	if err != nil {
		return err
	}
	if err := s.Init(); err != nil {
		return err
	}
	defer s.Fini()
	s.EnableMouse(tcell.MouseButtonEvents)

	a := &app{s: s, src: src, by: by, expanded: map[string]bool{}}

	done := make(chan struct{})
	defer close(done)
	go func() { // coalesce browser updates into redraws
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				_ = s.PostEvent(tcell.NewEventInterrupt(ctx))
				return
			case <-src.Updates():
				_ = s.PostEvent(tcell.NewEventInterrupt(nil))
				time.Sleep(100 * time.Millisecond)
			}
		}
	}()
	go func() { // keep "last seen" ages ticking
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				_ = s.PostEvent(tcell.NewEventInterrupt(nil))
			}
		}
	}()

	a.rebuild()
	for {
		a.draw()
		switch ev := s.PollEvent().(type) {
		case nil:
			return nil
		case *tcell.EventResize:
			s.Sync()
		case *tcell.EventInterrupt:
			if ev.Data() != nil {
				return nil
			}
			a.rebuild()
		case *tcell.EventKey:
			if a.key(ev) {
				return nil
			}
		case *tcell.EventMouse:
			a.mouse(ev)
		}
	}
}

// ---- model ----

func (a *app) groupKey(g *tree.Group) string { return a.by.String() + "/" + g.Key }

func (a *app) isExpanded(g *tree.Group) bool {
	if v, ok := a.expanded[a.groupKey(g)]; ok {
		return v
	}
	return a.expandAll || a.filter != ""
}

func (a *app) setExpanded(g *tree.Group, v bool) {
	a.expanded[a.groupKey(g)] = v
	a.rebuild()
}

// rebuild recomputes the visible rows, keeping the selection on the same
// node where possible.
func (a *app) rebuild() {
	svcs := a.src.Services()
	a.groups = tree.Build(svcs, tree.Options{By: a.by, Family: a.family, Filter: a.filter})
	a.services = 0
	lf := strings.ToLower(a.filter)
	for _, s := range svcs {
		if lf == "" || tree.Matches(s, lf) {
			a.services++
		}
	}

	a.rows = a.rows[:0]
	for i := range a.groups {
		g := &a.groups[i]
		gk := "g:" + a.groupKey(g)
		a.rows = append(a.rows, row{group: g, key: gk})
		if a.isExpanded(g) {
			for j := range g.Services {
				s := &g.Services[j]
				a.rows = append(a.rows, row{group: g, svc: s, key: gk + "\x00" + strings.ToLower(s.FullName())})
			}
		}
	}

	found := -1
	parent, _, _ := strings.Cut(a.selKey, "\x00")
	for i, r := range a.rows {
		if r.key == a.selKey {
			found = i
			break
		}
		if r.key == parent {
			found = i // fall back to the group if the service vanished
		}
	}
	if !a.moved {
		found = 0
	}
	if found >= 0 {
		a.sel = found
	}
	a.clamp()
}

func (a *app) clamp() {
	if a.sel >= len(a.rows) {
		a.sel = len(a.rows) - 1
	}
	if a.sel < 0 {
		a.sel = 0
	}
	key := ""
	if len(a.rows) > 0 {
		key = a.rows[a.sel].key
	}
	if key != a.selKey {
		a.selKey = key
		a.detailTop = 0
	}
}

func (a *app) move(delta int) {
	a.moved = true
	a.sel += delta
	a.clamp()
}

// current returns a copy of the selected row (rebuild reuses the row slice,
// so pointers into it would go stale), or nil when the tree is empty.
func (a *app) current() *row {
	if a.sel < len(a.rows) {
		r := a.rows[a.sel]
		return &r
	}
	return nil
}

func (a *app) setGrouping(by tree.GroupBy) {
	a.by = by
	a.sel, a.top, a.selKey, a.moved = 0, 0, "", false
	a.rebuild()
}

// ---- input ----

// key handles a key press and reports whether the app should quit.
func (a *app) key(ev *tcell.EventKey) bool {
	if ev.Key() == tcell.KeyCtrlC {
		return true
	}
	if a.editing {
		switch ev.Key() {
		case tcell.KeyEnter:
			a.editing = false
		case tcell.KeyEscape:
			a.editing, a.filter = false, ""
		case tcell.KeyBackspace, tcell.KeyBackspace2:
			if r := []rune(a.filter); len(r) > 0 {
				a.filter = string(r[:len(r)-1])
			} else {
				a.editing = false
			}
		case tcell.KeyCtrlU:
			a.filter = ""
		case tcell.KeyRune:
			a.filter += string(ev.Rune())
		case tcell.KeyUp:
			a.move(-1)
		case tcell.KeyDown:
			a.move(1)
		}
		a.rebuild()
		return false
	}

	page := max(a.bodyH-1, 1)
	switch ev.Key() {
	case tcell.KeyUp:
		a.move(-1)
	case tcell.KeyDown:
		a.move(1)
	case tcell.KeyPgUp:
		a.move(-page)
	case tcell.KeyPgDn:
		a.move(page)
	case tcell.KeyHome:
		a.move(-len(a.rows))
	case tcell.KeyEnd:
		a.move(len(a.rows))
	case tcell.KeyRight, tcell.KeyEnter:
		a.open()
	case tcell.KeyLeft:
		a.close()
	case tcell.KeyTab:
		a.setGrouping(a.by.Next(1))
	case tcell.KeyBacktab:
		a.setGrouping(a.by.Next(-1))
	case tcell.KeyEscape:
		if a.filter != "" {
			a.filter = ""
			a.rebuild()
		}
	case tcell.KeyRune:
		switch r := ev.Rune(); r {
		case 'q':
			return true
		case 'k':
			a.move(-1)
		case 'j':
			a.move(1)
		case 'l':
			a.open()
		case 'h':
			a.close()
		case ' ':
			if c := a.current(); c != nil {
				a.setExpanded(c.group, !a.isExpanded(c.group))
				a.selectGroup(c.group)
			}
		case 'g':
			a.setGrouping(a.by.Next(1))
		case 'G':
			a.setGrouping(a.by.Next(-1))
		case '1', '2', '3', '4', '5', '6', '7':
			a.setGrouping(tree.GroupBy(r - '1'))
		case 'f':
			a.family = a.family.Next()
			a.rebuild()
		case 'e', 'c':
			a.expandAll = r == 'e'
			a.expanded = map[string]bool{}
			if c := a.current(); c != nil {
				a.selKey, _, _ = strings.Cut(c.key, "\x00")
			}
			a.rebuild()
		case '/':
			a.editing = true
		case 'r':
			a.src.Refresh()
		case 'J':
			a.detailTop++
		case 'K':
			a.detailTop--
		}
	}
	return false
}

func (a *app) selectGroup(g *tree.Group) {
	a.selKey = "g:" + a.groupKey(g)
	a.rebuild()
}

func (a *app) open() {
	c := a.current()
	if c == nil || c.svc != nil {
		return
	}
	if a.isExpanded(c.group) {
		a.move(1) // already open: step into it
		return
	}
	a.setExpanded(c.group, true)
}

func (a *app) close() {
	c := a.current()
	if c == nil {
		return
	}
	if c.svc != nil {
		a.selectGroup(c.group)
		return
	}
	if a.isExpanded(c.group) {
		a.setExpanded(c.group, false)
	}
}

func (a *app) mouse(ev *tcell.EventMouse) {
	x, y := ev.Position()
	inTree := x < a.treeW
	b := ev.Buttons()
	switch {
	case b&tcell.WheelUp != 0:
		if inTree {
			a.move(-1)
		} else {
			a.detailTop--
		}
	case b&tcell.WheelDown != 0:
		if inTree {
			a.move(1)
		} else {
			a.detailTop++
		}
	case b&tcell.Button1 != 0:
		i := a.top + y - 1
		if !inTree || y < 1 || y > a.bodyH || i >= len(a.rows) {
			return
		}
		if i == a.sel && a.rows[i].svc == nil {
			g := a.rows[i].group
			a.setExpanded(g, !a.isExpanded(g))
			return
		}
		a.sel, a.moved = i, true
		a.clamp()
	}
}

// ---- drawing ----

// put draws str at (x, y) without passing maxX, marking truncation with an
// ellipsis. It returns the x position after the text.
func (a *app) put(x, y, maxX int, str string, st tcell.Style) int {
	for str != "" && x < maxX {
		rest, w := a.s.Put(x, y, str, st)
		if rest == str {
			break
		}
		if w == 0 {
			str = rest
			continue
		}
		if x+w > maxX {
			a.s.Put(x, y, " ", st)
			break
		}
		x, str = x+w, rest
	}
	if str != "" && maxX > 0 && x >= maxX {
		a.s.Put(maxX-1, y, "…", st)
	}
	return x
}

func (a *app) fill(x, y, maxX int, st tcell.Style) {
	for ; x < maxX; x++ {
		a.s.Put(x, y, " ", st)
	}
}

func (a *app) draw() {
	a.s.Clear()
	a.w, a.h = a.s.Size()
	a.bodyH = max(a.h-2, 0)
	a.treeW = min(max(a.w*2/5, 28), 64)
	if a.treeW > a.w-10 {
		a.treeW = a.w
	}

	a.drawHeader()
	a.drawTree()
	if a.treeW < a.w {
		for y := 1; y <= a.bodyH; y++ {
			a.s.Put(a.treeW, y, "│", stDim)
		}
		a.drawDetails(a.treeW+2, a.w)
	}
	a.drawFooter()
	a.s.Show()
}

func (a *app) drawHeader() {
	a.fill(0, 0, a.w, stBar)
	x := a.put(1, 0, a.w, "mdnsb", stBar.Bold(true))
	info := fmt.Sprintf("  by %s · %s · %d groups · %d services · %d types",
		a.by, a.family, len(a.groups), a.services, a.src.TypeCount())
	if a.filter != "" && !a.editing {
		info += " · filter: " + a.filter
	}
	a.put(x, 0, a.w, info, stBar)
}

func (a *app) drawFooter() {
	y := a.h - 1
	if y < 1 {
		return
	}
	if a.editing {
		x := a.put(1, y, a.w, "filter: ", stBold)
		x = a.put(x, y, a.w, a.filter, stDefault)
		a.s.ShowCursor(x, y)
		a.put(x+2, y, a.w, "  (enter to keep, esc to clear)", stDim)
		return
	}
	a.s.HideCursor()
	a.put(1, y, a.w, "↑↓ move  ←→ fold  e/c all  g/1-7 group  f v4/v6  / filter  r refresh  J/K details  q quit", stDim)
}

func (a *app) drawTree() {
	if a.sel < a.top {
		a.top = a.sel
	}
	if a.sel >= a.top+a.bodyH {
		a.top = a.sel - a.bodyH + 1
	}
	a.top = max(min(a.top, len(a.rows)-a.bodyH), 0)

	if len(a.rows) == 0 {
		msg := "listening for services…"
		if a.filter != "" {
			msg = "nothing matches the filter"
		}
		a.put(1, 1, a.treeW, msg, stDim)
		return
	}
	for i := 0; i < a.bodyH && a.top+i < len(a.rows); i++ {
		r := a.rows[a.top+i]
		y := i + 1
		selected := a.top+i == a.sel
		base, dim := stDefault, stDim
		// Services that said goodbye are grayed out, as is a group once
		// everything in it has gone.
		if (r.svc != nil && r.svc.Gone) || (r.svc == nil && allGone(r.group)) {
			base, dim = stGone, stGone
		}
		if selected {
			base, dim = base.Reverse(true), base.Reverse(true)
			a.fill(0, y, a.treeW, base)
		}
		if r.svc == nil {
			marker := "▸ "
			if a.isExpanded(r.group) {
				marker = "▾ "
			}
			count := fmt.Sprintf(" %d ", len(r.group.Services))
			limit := max(a.treeW-len(count), 4)
			x := a.put(1, y, limit, marker, dim)
			x = a.put(x, y, limit, clean(r.group.Label), base.Bold(true))
			if r.group.Hint != "" {
				a.put(x+2, y, limit, clean(r.group.Hint), dim)
			}
			a.put(a.treeW-len(count), y, a.treeW, count, dim)
			continue
		}
		label, hint := tree.LeafLabel(a.by, *r.svc)
		x := a.put(5, y, a.treeW, clean(label), base)
		if hint != "" {
			a.put(x+2, y, a.treeW, clean(hint), dim)
		}
	}
}

func allGone(g *tree.Group) bool {
	for _, s := range g.Services {
		if !s.Gone {
			return false
		}
	}
	return true
}

// line is one row of the details pane.
type line struct {
	label, value string
	style        tcell.Style
}

func (a *app) drawDetails(x0, x1 int) {
	width := x1 - x0 - 1
	c := a.current()
	if c == nil || width < 4 {
		return
	}
	var lines []line
	if c.svc != nil {
		lines = serviceLines(*c.svc, a.family)
	} else {
		lines = a.groupLines(c.group)
	}

	// Lay out label/value pairs, wrapping long values.
	labelW := 0
	for _, l := range lines {
		if l.value != "" {
			labelW = max(labelW, len([]rune(l.label)))
		}
	}
	labelW = min(labelW, max(width/3, 8))
	type cell struct {
		label, value string
		style        tcell.Style
	}
	var out []cell
	for _, l := range lines {
		if l.value == "" {
			out = append(out, cell{label: l.label, style: l.style})
			continue
		}
		for i, part := range wrap(l.value, max(width-labelW-2, 8)) {
			lbl := ""
			if i == 0 {
				lbl = l.label
			}
			out = append(out, cell{label: lbl, value: part, style: l.style})
		}
	}

	a.detailMax = max(len(out)-a.bodyH, 0)
	a.detailTop = max(min(a.detailTop, a.detailMax), 0)
	for i := 0; i < a.bodyH && a.detailTop+i < len(out); i++ {
		l := out[a.detailTop+i]
		y := i + 1
		if l.value == "" {
			a.put(x0, y, x1-1, l.label, l.style)
			continue
		}
		a.put(x0, y, x0+labelW, l.label, stDim)
		a.put(x0+labelW+2, y, x1-1, l.value, l.style)
	}
	if a.detailMax > 0 {
		pos := fmt.Sprintf(" %d/%d ", a.detailTop+a.bodyH, len(out))
		a.put(x1-len(pos), a.bodyH, x1, pos, stDim)
	}
}

func serviceLines(s mdns.Service, fam tree.Family) []line {
	now := time.Now()
	ls := []line{
		{label: clean(s.Instance), style: stTitle},
		{label: s.Type + " · " + s.Domain, style: stAccent},
		{},
	}
	if s.Gone {
		ls = append(ls, line{"Status", "gone (said goodbye " + ago(now.Sub(s.LastSeen)) + ")", stGone})
	}
	if s.Resolved {
		ls = append(ls,
			line{"Host", s.Host, stDefault},
			line{"Port", fmt.Sprint(s.Port), stDefault})
		addrs := fam.Addrs(s)
		switch {
		case len(s.Addrs) == 0:
			ls = append(ls, line{"Addresses", "resolving…", stDim})
		case len(addrs) == 0:
			ls = append(ls, line{"Addresses", fmt.Sprintf("none (%d hidden, f to show)", len(s.Addrs)), stDim})
		}
		for i, addr := range addrs {
			lbl := ""
			if i == 0 {
				lbl = "Addresses"
			}
			ls = append(ls, line{lbl, addr.String(), stDefault})
		}
	} else {
		ls = append(ls, line{"Host", "resolving…", stDim})
	}
	ls = append(ls,
		line{"Interfaces", strings.Join(s.Ifaces, ", "), stDefault},
		line{"Full name", clean(s.FullName()), stDefault},
		line{"First seen", s.FirstSeen.Format("15:04:05") + " (" + ago(now.Sub(s.FirstSeen)) + ")", stDefault},
		line{"Last seen", ago(now.Sub(s.LastSeen)), stDefault},
		line{"TTL", s.TTL.String(), stDefault},
	)
	if len(s.TXT) > 0 {
		ls = append(ls, line{}, line{label: "TXT", style: stBold})
		for _, t := range s.TXT {
			if t == "" {
				continue
			}
			k, v, ok := strings.Cut(t, "=")
			switch {
			case !ok:
				v = "(set)"
			case v == "":
				v = "(empty)"
			}
			ls = append(ls, line{clean(k), clean(v), stDefault})
		}
	}
	return ls
}

func (a *app) groupLines(g *tree.Group) []line {
	hosts, addrs := map[string]bool{}, map[string]bool{}
	var addrList []string
	for _, s := range g.Services {
		if s.Host != "" {
			hosts[s.Host] = true
		}
		for _, ad := range a.family.Addrs(s) {
			if !addrs[ad.String()] {
				addrs[ad.String()] = true
				addrList = append(addrList, ad.String())
			}
		}
	}
	hostList := make([]string, 0, len(hosts))
	for h := range hosts {
		hostList = append(hostList, h)
	}
	sort.Strings(hostList)

	ls := []line{
		{label: clean(g.Label), style: stTitle},
		{label: fmt.Sprintf("%s · %d services", a.by, len(g.Services)), style: stAccent},
		{},
	}
	multi := func(label string, vals []string, limit int) {
		for i, v := range vals {
			if i == limit {
				ls = append(ls, line{"", fmt.Sprintf("… %d more", len(vals)-limit), stDim})
				break
			}
			lbl := ""
			if i == 0 {
				lbl = label
			}
			ls = append(ls, line{lbl, v, stDefault})
		}
	}
	multi("Hosts", hostList, 8)
	multi("Addresses", addrList, 8)
	ls = append(ls, line{}, line{label: "Services", style: stBold})
	for _, s := range g.Services {
		v := s.Type
		if s.Resolved {
			v += fmt.Sprintf(" :%d", s.Port)
		}
		st := stDefault
		if s.Gone {
			st = stGone
		}
		ls = append(ls, line{clean(s.Instance), v, st})
	}
	return ls
}

// ---- text helpers ----

// clean makes arbitrary record data safe to print: control characters and
// invalid bytes (TXT values are often binary) become a placeholder.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == unicode.ReplacementChar || !unicode.IsPrint(r) {
			return '·'
		}
		return r
	}, s)
}

// wrap splits s into chunks of at most width runes.
func wrap(s string, width int) []string {
	r := []rune(s)
	if len(r) <= width {
		return []string{s}
	}
	var out []string
	for len(r) > width {
		out = append(out, string(r[:width]))
		r = r[width:]
	}
	return append(out, string(r))
}

func ago(d time.Duration) string {
	switch {
	case d < time.Second:
		return "just now"
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm%02ds ago", int(d.Minutes()), int(d.Seconds())%60)
	default:
		return fmt.Sprintf("%dh%02dm ago", int(d.Hours()), int(d.Minutes())%60)
	}
}
