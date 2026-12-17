package dav

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
)

// dirEntry is one listed child.
type dirEntry struct {
	name string
	info fs.FileInfo
}

type dirListing struct {
	entries []dirEntry
	err     error
}

type dirFuture struct {
	done chan struct{}
	res  dirListing
	slot bool // holds a prefetch slot until consumed
}

// walker lists directories of one share, prefetching subdirectories in
// parallel while output stays in deterministic depth-first order.
type walker struct {
	share    *Share
	hideJunk bool
	sem      chan struct{} // prefetch slots; nil disables prefetch
}

func newWalker(s *Share, workers int) *walker {
	w := &walker{share: s, hideJunk: s.Cfg.JunkFiles == "hide"}
	if workers > 1 {
		w.sem = make(chan struct{}, workers*4)
	}
	return w
}

// visible reports whether a child name should appear in listings.
func (w *walker) visible(name string) bool {
	if isHiddenName(name) {
		return false
	}
	if w.hideJunk && isJunkName(name) {
		return false
	}
	return true
}

// list reads a directory, sorted by name. Symlinks are followed only when they
// stay inside the share; others are skipped.
func (w *walker) list(rel string) dirListing {
	name := rel
	if name == "" {
		name = "."
	}
	f, err := openNoatime(w.share.Root, name)
	if err != nil {
		return dirListing{err: err}
	}
	defer f.Close()
	var out []dirEntry
	for {
		des, err := f.ReadDir(4096)
		for _, de := range des {
			n := de.Name()
			if !w.visible(n) {
				continue
			}
			info, ierr := de.Info()
			if ierr != nil {
				continue // vanished
			}
			if info.Mode()&fs.ModeSymlink != 0 {
				child := n
				if rel != "" {
					child = rel + "/" + n
				}
				info, ierr = w.share.Root.Stat(child)
				if ierr != nil {
					continue // dangling or escapes the share
				}
			}
			if !info.Mode().IsRegular() && !info.IsDir() {
				continue // devices, sockets, fifos
			}
			out = append(out, dirEntry{name: n, info: info})
		}
		if err == io.EOF || len(des) == 0 {
			break
		}
		if err != nil {
			return dirListing{entries: out, err: err}
		}
	}
	slices.SortFunc(out, func(a, b dirEntry) int { return strings.Compare(a.name, b.name) })
	return dirListing{entries: out}
}

// prefetch starts listing rel in the background if a slot is free.
func (w *walker) prefetch(rel string) *dirFuture {
	if w.sem == nil {
		return nil
	}
	select {
	case w.sem <- struct{}{}:
	default:
		return nil
	}
	f := &dirFuture{done: make(chan struct{}), slot: true}
	go func() {
		f.res = w.list(rel)
		close(f.done)
	}()
	return f
}

func (w *walker) await(f *dirFuture, rel string) dirListing {
	if f == nil {
		return w.list(rel)
	}
	<-f.done
	if f.slot {
		<-w.sem
	}
	return f.res
}

// release frees futures that will not be consumed (walk aborted).
func (w *walker) release(fs []*dirFuture) {
	for _, f := range fs {
		if f != nil {
			go func(f *dirFuture) {
				<-f.done
				<-w.sem
			}(f)
		}
	}
}

// errStopWalk ends a walk early without error.
var errStopWalk = errors.New("stop walk")

// walkFunc is called for each entry below the start, in depth-first pre-order.
// rel is the share-relative path; depth is 1 for direct children.
type walkFunc func(rel string, info fs.FileInfo, depth int) error

// dirErrFunc is called when a directory cannot be read.
type dirErrFunc func(rel string, err error) error

// walk visits the children of start up to maxDepth (depthInfinity for no limit).
// cursor, when non-empty, is a share-relative path: entries up to and including it
// (in walk order) are skipped.
func (w *walker) walk(ctx context.Context, start string, maxDepth int, cursor string, fn walkFunc, onErr dirErrFunc) error {
	var cur []string
	if cursor != "" {
		rest := cursor
		if start != "" {
			if !strings.HasPrefix(cursor, start+"/") {
				return errBadCursor
			}
			rest = cursor[len(start)+1:]
		}
		cur = strings.Split(rest, "/")
	}
	err := w.walkDir(ctx, start, nil, 1, maxDepth, cur, fn, onErr)
	if errors.Is(err, errStopWalk) {
		return nil
	}
	return err
}

var errBadCursor = errors.New("cursor is not inside the listed collection")

func (w *walker) walkDir(ctx context.Context, rel string, fut *dirFuture, depth, maxDepth int, cur []string, fn walkFunc, onErr dirErrFunc) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	l := w.await(fut, rel)
	if l.err != nil {
		if onErr != nil {
			if err := onErr(rel, l.err); err != nil {
				return err
			}
		}
		if len(l.entries) == 0 {
			return nil
		}
	}
	descend := maxDepth == depthInfinity || depth < maxDepth
	// Start prefetching subdirectories that will be visited.
	var futs []*dirFuture
	if descend {
		futs = make([]*dirFuture, len(l.entries))
		for i, e := range l.entries {
			if e.info.IsDir() && (len(cur) == 0 || e.name >= cur[0]) {
				futs[i] = w.prefetch(joinRel(rel, e.name))
			}
		}
	}
	for i, e := range l.entries {
		var f *dirFuture
		if futs != nil {
			f = futs[i]
			futs[i] = nil
		}
		childCur := []string(nil)
		emit := true
		if len(cur) > 0 {
			switch {
			case e.name < cur[0]:
				if f != nil {
					w.release([]*dirFuture{f})
				}
				continue
			case e.name == cur[0]:
				emit = false
				childCur = cur[1:]
			}
			if e.name > cur[0] {
				cur = nil
			}
		}
		child := joinRel(rel, e.name)
		if emit {
			if err := fn(child, e.info, depth); err != nil {
				w.release(futs)
				if f != nil {
					w.release([]*dirFuture{f})
				}
				return err
			}
		}
		if e.info.IsDir() && descend {
			if err := w.walkDir(ctx, child, f, depth+1, maxDepth, childCur, fn, onErr); err != nil {
				w.release(futs)
				return err
			}
		} else if f != nil {
			w.release([]*dirFuture{f})
		}
		if len(cur) > 0 && e.name == cur[0] {
			cur = nil
		}
	}
	return nil
}

func joinRel(dir, name string) string {
	if dir == "" {
		return name
	}
	return dir + "/" + name
}

// openDirFile opens the directory containing rel (for fsync after rename).
func openDirFile(s *Share, rel string) (*os.File, error) {
	d := "."
	if i := strings.LastIndexByte(rel, '/'); i >= 0 {
		d = rel[:i]
	}
	return s.Root.Open(d)
}
