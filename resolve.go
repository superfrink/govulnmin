package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// A plan is minimal per module, but go get applies a whole set at once: every
// module named on its command line is pinned to the version given there. So a
// set that MVS would not have chosen is not a smaller fix, it is no fix at
// all — go get rejects the command and writes nothing:
//
//	go: golang.org/x/net@v0.62.0 requires golang.org/x/sys@v0.49.0, not golang.org/x/sys@v0.44.0
//
// What "smallest" means is therefore the smallest coherent set: each module
// stays at the lowest version that clears its own advisories unless another
// planned version requires it higher. resolveVersions does that by reading the
// go.mod of every planned version and raising the plan to a fixpoint.

// maxResolveRounds bounds the fixpoint. Every round that changes anything
// raises at least one version to a version some other planned module names, so
// a graph settles in as many rounds as it has plan entries; the bound is only
// there to stop a pathological graph from looping.
const maxResolveRounds = 16

// requirement is one require line of a module's go.mod.
type requirement struct {
	module  string
	version string
}

// moduleMeta is what reading a module version's go.mod says about it.
type moduleMeta struct {
	requires []requirement
	goVer    string // the go directive, e.g. "1.26.0"
}

// metaFunc reports a module version's go.mod. Tests pass a map; the tool
// reads it from the module cache.
type metaFunc func(module, version string) (moduleMeta, error)

// resolveVersions raises planned versions until the set can be applied in one
// go get. It also notes a planned version whose go directive is above this
// module's: go get raises the go directive to take it, and cannot if
// GOTOOLCHAIN pins an older toolchain.
//
// The plan is left alone when it cannot be checked: an unreadable go.mod is
// reported once and the run carries on, because a conflict is still reported
// by go get itself.
func resolveVersions(p *plan, meta metaFunc, goVer string) {
	// One planned change cannot conflict with another, and a single-module
	// plan must not need the network just to be printed.
	if len(p.modules) < 2 {
		return
	}

	type result struct {
		meta moduleMeta
		err  error
	}
	cache := map[string]result{}
	get := func(module, ver string) (moduleMeta, error) {
		key := module + "@" + ver
		if r, ok := cache[key]; ok {
			return r.meta, r.err
		}
		m, err := meta(module, ver)
		cache[key] = result{m, err}
		return m, err
	}

	index := make(map[string]int, len(p.modules))
	for i := range p.modules {
		index[p.modules[i].module] = i
	}

	failed := map[string]bool{}
	var goNeed version
	goNeedBy := ""
	for round := 0; round < maxResolveRounds; round++ {
		raised := false
		for i := range p.modules {
			c := &p.modules[i]
			m, err := get(c.module, c.to)
			if err != nil {
				if !failed[c.module] {
					failed[c.module] = true
					note := fmt.Sprintf(
						"%s %s: could not read its go.mod to check the plan for version conflicts: %v",
						c.module, c.to, err)
					if !contains(p.notes, note) {
						p.notes = append(p.notes, note)
					}
				}
				continue
			}
			if need, ok := parseVersion("go" + m.goVer); ok && m.goVer != "" {
				if cur, ok := parseVersion("go" + goVer); ok && compareVersion(need, cur) > 0 {
					if goNeedBy == "" || compareVersion(need, goNeed) > 0 {
						goNeed, goNeedBy = need, c.module+" "+c.to
					}
				}
			}
			for _, req := range m.requires {
				j, ok := index[req.module]
				if !ok || j == i {
					continue
				}
				d := &p.modules[j]
				want, ok1 := parseVersion(req.version)
				have, ok2 := parseVersion(d.to)
				if !ok1 || !ok2 || compareVersion(want, have) <= 0 {
					continue
				}
				if d.minTo == "" {
					d.minTo = d.to // the advisory minimum, kept for the note
				}
				d.to = "v" + strings.TrimPrefix(req.version, "v")
				by := c.module + " " + c.to
				if !contains(d.raisedBy, by) {
					d.raisedBy = append(d.raisedBy, by)
				}
				raised = true
			}
		}
		if !raised {
			break
		}
	}

	for i := range p.modules {
		sort.Strings(p.modules[i].raisedBy)
	}
	if goNeedBy != "" {
		p.notes = append(p.notes, fmt.Sprintf(
			"%s needs go >= %s, above this module's go %s; go get raises the go directive to take it (and fails if GOTOOLCHAIN pins an older toolchain)",
			goNeedBy, goNeed.String(), goVer))
	}
	sort.Strings(p.notes)
}

// goModMeta reads a module version's go.mod from the module cache, fetching it
// if needed, and parses it with go mod edit, which is the one parser that
// agrees with go get about what a go.mod means.
func goModMeta(r *runner) metaFunc {
	return func(module, ver string) (moduleMeta, error) {
		out, err := r.outputEither("go", "mod", "download", "-json", module+"@"+ver)
		var dl struct {
			GoMod string
			Error string
		}
		if out != "" {
			if uerr := json.Unmarshal([]byte(out), &dl); uerr != nil && err == nil {
				return moduleMeta{}, fmt.Errorf("parsing go mod download output: %w", uerr)
			}
		}
		if dl.GoMod == "" {
			// A module whose go.mod needs a newer Go, or that cannot be
			// fetched, reports it in Error but still gives the file when it
			// has one; without a file there is nothing to read.
			msg := dl.Error
			if msg == "" {
				if err != nil {
					msg = err.Error()
				} else {
					msg = "no go.mod in the module cache"
				}
			}
			return moduleMeta{}, fmt.Errorf("%s", firstLines(msg, 3))
		}

		// go mod edit wants the file under a name ending in .mod and it runs
		// inside the module being fixed, so read a copy and leave the cache
		// alone.
		dir, err := os.MkdirTemp("", "govulnmin-mod-")
		if err != nil {
			return moduleMeta{}, err
		}
		defer os.RemoveAll(dir)
		data, err := os.ReadFile(dl.GoMod)
		if err != nil {
			return moduleMeta{}, err
		}
		modfile := filepath.Join(dir, "dep.mod")
		if err := os.WriteFile(modfile, data, 0o644); err != nil {
			return moduleMeta{}, err
		}

		out, err = r.output("go", "mod", "edit", "-modfile="+modfile, "-json")
		if err != nil {
			return moduleMeta{}, fmt.Errorf("reading %s@%s's go.mod: %w", module, ver, err)
		}
		var raw struct {
			Go      string
			Require []struct{ Path, Version string }
		}
		if err := json.Unmarshal([]byte(out), &raw); err != nil {
			return moduleMeta{}, fmt.Errorf("parsing %s@%s's go.mod: %w", module, ver, err)
		}
		m := moduleMeta{goVer: raw.Go}
		for _, req := range raw.Require {
			if req.Path == "" || req.Version == "" {
				continue
			}
			m.requires = append(m.requires, requirement{module: req.Path, version: req.Version})
		}
		return m, nil
	}
}
