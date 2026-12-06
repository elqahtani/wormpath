package analyze

import (
	"sort"
	"strings"
)

// Node kinds.
const (
	NodeExternal = "external"
	NodeJob      = "job"
	NodePackage  = "package"
	NodeCred     = "credential"
)

// Edge kinds.
const (
	EdgeRunsDep        = "runs-dependency-code"
	EdgePublishCred    = "steals-publish-credential"
	EdgeReadsSecret    = "reads-secret"
	EdgeTokenWrite     = "abuses-GITHUB_TOKEN"
	EdgeArtifactPoison = "poisons-build-artifact"
	EdgeCachePoison    = "poisons-cache"
	EdgeRunnerPersist  = "persists-on-self-hosted-runner"
	EdgeInstalledBy    = "installed-by"
)

// Node is a vertex in the propagation graph.
type Node struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Label string `json:"label"`
	Repo  string `json:"repo,omitempty"`
	Sub   string `json:"sub,omitempty"` // secondary label (credential kind, ecosystem ...)
}

// Edge is a directed propagation step.
type Edge struct {
	From       string `json:"from"`
	To         string `json:"to"`
	Kind       string `json:"kind"`
	Confidence string `json:"confidence"` // high | medium
	Detail     string `json:"detail"`
}

// Graph is the org-wide propagation graph.
type Graph struct {
	Nodes []*Node `json:"nodes"`
	Edges []*Edge `json:"edges"`
	idx   map[string]*Node
	adj   map[string][]*Edge
	seenE map[string]bool
}

func (g *Graph) node(id, kind, label, repo, sub string) *Node {
	if n, ok := g.idx[id]; ok {
		return n
	}
	n := &Node{ID: id, Kind: kind, Label: label, Repo: repo, Sub: sub}
	g.idx[id] = n
	g.Nodes = append(g.Nodes, n)
	return n
}

func (g *Graph) edge(from, to, kind, conf, detail string) {
	key := from + "|" + to + "|" + kind
	if g.seenE[key] {
		return
	}
	g.seenE[key] = true
	e := &Edge{From: from, To: to, Kind: kind, Confidence: conf, Detail: detail}
	g.Edges = append(g.Edges, e)
	g.adj[from] = append(g.adj[from], e)
}

// Node returns a node by id.
func (g *Graph) Node(id string) *Node { return g.idx[id] }

// BuildGraph creates the propagation graph from job analyses.
func BuildGraph(jobs []*JobAnalysis) *Graph {
	g := &Graph{idx: map[string]*Node{}, adj: map[string][]*Edge{}, seenE: map[string]bool{}}
	ext := g.node("external", NodeExternal, "Any compromised third-party dependency", "", "patient zero")

	pkgNode := func(ref string, eco string) string {
		id := "pkg:" + ref
		g.node(id, NodePackage, strings.TrimPrefix(ref, eco+":"), "", eco)
		return id
	}
	jobNode := func(ja *JobAnalysis) string {
		id := "job:" + ja.ID()
		g.node(id, NodeJob, ja.Short(), ja.Repo.Name, ja.Workflow.File)
		return id
	}

	for _, ja := range jobs {
		if !ja.HasActiveExec() {
			continue
		}
		jid := jobNode(ja)
		g.edge(ext.ID, jid, EdgeRunsDep, "high", ja.Active[0].String())

		publishCreds := map[string]bool{}
		if reach, names := ja.PublishReach(); reach != "" {
			for _, n := range names {
				publishCreds[n] = true
			}
			for _, t := range ja.Targets {
				g.edge(jid, pkgNode(t.String(), string(t.Ecosystem)), EdgePublishCred, "high",
					string(reach)+": "+strings.Join(names, ", "))
			}
		}
		for _, rc := range ja.ReachableCreds() {
			if publishCreds[rc.Name] {
				continue
			}
			cid := "cred:" + ja.Repo.Name + ":" + rc.Name
			g.node(cid, NodeCred, rc.Name, ja.Repo.Name, rc.Kind)
			g.edge(jid, cid, EdgeReadsSecret, "high", string(rc.Reach)+" via "+rc.Source)
		}
		wp := ja.WritePerms()
		if len(wp) > 0 && (contains(wp, "contents") || contains(wp, "write-all") || strings.HasPrefix(wp[0], "undeclared")) {
			cid := "cred:" + ja.Repo.Name + ":GITHUB_TOKEN"
			g.node(cid, NodeCred, "GITHUB_TOKEN → push to "+ja.Repo.Name, ja.Repo.Name, "github-token")
			reach := ReachSameJob
			if ja.PersistedAt >= 0 {
				for _, e := range ja.Active {
					if e.Step.Index > ja.PersistedAt {
						reach = ReachDirect
					}
				}
			}
			conf := "high"
			if strings.HasPrefix(wp[0], "undeclared") {
				conf = "medium"
			}
			g.edge(jid, cid, EdgeTokenWrite, conf, string(reach)+"; write scopes: "+strings.Join(wp, ", "))
		}
	}

	// Bridges into jobs that publish without running dependency code themselves.
	for _, a := range jobs {
		if !a.HasActiveExec() {
			continue
		}
		aid := "job:" + a.ID()
		for _, b := range jobs {
			if a == b || len(b.Targets) == 0 {
				continue
			}
			for _, t := range b.Targets {
				pid := pkgNode(t.String(), string(t.Ecosystem))
				if b.Workflow == a.Workflow && artifactLink(a, b) {
					g.edge(aid, pid, EdgeArtifactPoison, "medium",
						"artifact built in "+a.Job.ID+" is published by "+b.Job.ID+" (no credential theft needed)")
				}
				if b.Repo == a.Repo && a.DefaultCtx && b.UsesCache && !b.HasActiveExec() {
					g.edge(aid, pid, EdgeCachePoison, "medium",
						a.Job.ID+" runs in a default-branch context; "+b.Job.ID+" restores a cache before publishing")
				}
				if a.Job.SelfHosted && b.Job.SelfHosted && labelsOverlap(a.Job.RunsOn, b.Job.RunsOn) {
					g.edge(aid, pid, EdgeRunnerPersist, "medium",
						"shared self-hosted runner labels "+strings.Join(b.Job.RunsOn, ","))
				}
			}
		}
	}

	// Published internal packages are installed by other jobs: that's the next hop.
	for _, ja := range jobs {
		if !ja.HasActiveExec() {
			continue
		}
		for _, c := range ja.Consumes {
			pid := "pkg:" + c.String()
			if g.idx[pid] == nil {
				continue
			}
			g.edge(pid, jobNode(ja), EdgeInstalledBy, "high", "declared dependency of "+ja.Repo.Name)
		}
	}
	return g
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func artifactLink(a, b *JobAnalysis) bool {
	if len(a.Uploads) == 0 || len(b.Downloads) == 0 {
		return false
	}
	for _, d := range b.Downloads {
		for _, u := range a.Uploads {
			if d == "" || d == u {
				return true
			}
		}
	}
	return false
}

func labelsOverlap(a, b []string) bool {
	set := map[string]bool{}
	for _, l := range a {
		set[strings.ToLower(l)] = true
	}
	for _, l := range b {
		if set[strings.ToLower(l)] {
			return true
		}
	}
	return false
}

// Chain is one propagation path from patient zero to a sink.
type Chain struct {
	Nodes []*Node `json:"nodes"`
	Edges []*Edge `json:"edges"`
	Hops  int     `json:"hops"` // number of internal packages the worm re-publishes on the way
}

// Chains returns, for every package and credential, the propagation path from patient zero that
// passes through the most re-published packages (the worm's worst case), sorted most dangerous first.
// Paths are simple (no repeated nodes); the search is bounded for large organisations.
func (g *Graph) Chains() []Chain {
	best := map[string]Chain{}
	const maxDepth, maxVisits = 16, 200000
	visits := 0
	onPath := map[string]bool{"external": true}
	var nodes []*Node
	var edges []*Edge
	var dfs func(cur string, hops int)
	dfs = func(cur string, hops int) {
		visits++
		if visits > maxVisits || len(edges) >= maxDepth {
			return
		}
		for _, e := range g.adj[cur] {
			if onPath[e.To] {
				continue
			}
			n := g.idx[e.To]
			h := hops
			if n.Kind == NodePackage {
				h++
			}
			nodes, edges = append(nodes, n), append(edges, e)
			onPath[e.To] = true
			if n.Kind == NodePackage || n.Kind == NodeCred {
				b, ok := best[n.ID]
				if !ok || h > b.Hops || (h == b.Hops && len(edges) < len(b.Edges)) {
					best[n.ID] = Chain{
						Nodes: append([]*Node{g.idx["external"]}, append([]*Node(nil), nodes...)...),
						Edges: append([]*Edge(nil), edges...),
						Hops:  h,
					}
				}
			}
			dfs(e.To, h)
			onPath[e.To] = false
			nodes, edges = nodes[:len(nodes)-1], edges[:len(edges)-1]
		}
	}
	dfs("external", 0)
	var chains []Chain
	for _, n := range g.Nodes {
		if c, ok := best[n.ID]; ok {
			chains = append(chains, c)
		}
	}
	sort.SliceStable(chains, func(i, j int) bool {
		if chains[i].Hops != chains[j].Hops {
			return chains[i].Hops > chains[j].Hops
		}
		return len(chains[i].Nodes) > len(chains[j].Nodes)
	})
	// Drop chains that are a prefix of a longer chain: they add no information.
	var out []Chain
	for i, c := range chains {
		redundant := false
		for j, d := range chains {
			if i != j && len(d.Nodes) > len(c.Nodes) && isPrefix(c.Nodes, d.Nodes) {
				redundant = true
				break
			}
		}
		if !redundant {
			out = append(out, c)
		}
	}
	return out
}

func isPrefix(a, b []*Node) bool {
	for i := range a {
		if a[i].ID != b[i].ID {
			return false
		}
	}
	return true
}

// BlastRadius returns the package and credential nodes reachable from a node.
func (g *Graph) BlastRadius(from string) (pkgs, creds []*Node) {
	seen := map[string]bool{from: true}
	queue := []string{from}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, e := range g.adj[cur] {
			if seen[e.To] {
				continue
			}
			seen[e.To] = true
			queue = append(queue, e.To)
			switch g.idx[e.To].Kind {
			case NodePackage:
				pkgs = append(pkgs, g.idx[e.To])
			case NodeCred:
				creds = append(creds, g.idx[e.To])
			}
		}
	}
	return
}

// PatientZero is an entry job ranked by how far a worm entering there spreads.
type PatientZero struct {
	Job   *Node   `json:"job"`
	Pkgs  []*Node `json:"packages"`
	Creds []*Node `json:"credentials"`
}

// EntryPoints ranks every job that runs dependency code by blast radius.
func (g *Graph) EntryPoints() []PatientZero {
	var out []PatientZero
	for _, e := range g.adj["external"] {
		p, c := g.BlastRadius(e.To)
		out = append(out, PatientZero{Job: g.idx[e.To], Pkgs: p, Creds: c})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if len(out[i].Pkgs) != len(out[j].Pkgs) {
			return len(out[i].Pkgs) > len(out[j].Pkgs)
		}
		return len(out[i].Creds) > len(out[j].Creds)
	})
	return out
}
