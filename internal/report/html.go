package report

import (
	_ "embed"
	"encoding/json"
	"html/template"
	"io"
	"sort"

	"github.com/elqahtani/wormpath/internal/analyze"
)

//go:embed html.tmpl
var htmlTemplate string

type layoutNode struct {
	*analyze.Node
	X, Y int
}

// HTML writes a self-contained, offline report with an interactive propagation graph.
func HTML(w io.Writer, r *Result) error {
	g := r.Graph
	// BFS levels from patient zero give a left-to-right layout.
	level := map[string]int{"external": 0}
	queue := []string{"external"}
	adj := map[string][]string{}
	for _, e := range g.Edges {
		adj[e.From] = append(adj[e.From], e.To)
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, nx := range adj[cur] {
			if _, ok := level[nx]; !ok {
				level[nx] = level[cur] + 1
				queue = append(queue, nx)
			}
		}
	}
	cols := map[int][]*analyze.Node{}
	maxLevel := 0
	for _, n := range g.Nodes {
		l, ok := level[n.ID]
		if !ok {
			continue
		}
		cols[l] = append(cols[l], n)
		if l > maxLevel {
			maxLevel = l
		}
	}
	const colW, rowH, padX, padY = 250, 78, 24, 30
	var nodes []layoutNode
	maxRows := 0
	for l := 0; l <= maxLevel; l++ {
		c := cols[l]
		sort.SliceStable(c, func(i, j int) bool {
			if c[i].Kind != c[j].Kind {
				return c[i].Kind < c[j].Kind
			}
			return c[i].Label < c[j].Label
		})
		if len(c) > maxRows {
			maxRows = len(c)
		}
		for i, n := range c {
			nodes = append(nodes, layoutNode{Node: n, X: padX + l*colW, Y: padY + i*rowH})
		}
	}
	data := map[string]any{
		"nodes": nodes, "edges": g.Edges, "width": padX*2 + (maxLevel+1)*colW, "height": padY*2 + maxRows*rowH,
	}
	gj, err := json.Marshal(data)
	if err != nil {
		return err
	}
	chains := r.Chains
	if len(chains) > 12 {
		chains = chains[:12]
	}
	t, err := template.New("r").Funcs(template.FuncMap{
		"rule": analyze.RuleByID,
		"add1": func(i int) int { return i + 1 },
	}).Parse(htmlTemplate)
	if err != nil {
		return err
	}
	return t.Execute(w, map[string]any{
		"R":      r,
		"Chains": chains,
		"Graph":  template.JS(gj),
	})
}
