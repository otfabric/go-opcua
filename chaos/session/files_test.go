// SPDX-License-Identifier: MIT

package session

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/otfabric/go-opcua/filetransfer"
	"github.com/otfabric/go-opcua/id"
	"github.com/otfabric/go-opcua/internal/testutil/chaoskit"
	"github.com/otfabric/go-opcua/internal/testutil/conformkit"
	"github.com/otfabric/go-opcua/server"
	"github.com/otfabric/go-opcua/ua"
)

// TestFileDirectoryParallel: several sessions create, move, delete, write and
// read the same files of a file system (OPC 10000-20 §4.3). Of those that
// create, move or delete one at the same time exactly one succeeds (one that
// overlaps the running Method of the file system gets Bad_TooManyOperations,
// one after it the status of the spec), the
// address space is as the storage, and a reader gets the content of one
// writer, whole: a file that is open for writing cannot be read (§4.2.2).
func TestFileDirectoryParallel(t *testing.T) {
	const clients, rounds = 4, 12
	backend := server.NewMemoryDirectory()
	var root *ua.NodeID
	srv, url := conformkit.NewServerPrepared(t, func(srv *server.Server) {
		ns := server.NewNodeNameSpace(srv, "urn:chaos:session:files")
		r, err := srv.Namespace(0)
		require.NoError(t, err)
		r.Objects().AddRef(ns.Objects(), id.HasComponent, true)
		root = ua.NewStringNodeID(ns.ID(), "fs")
		_, err = srv.AddFileDirectory(ns.Objects().ID(), root, &ua.QualifiedName{Name: "FileSystem"},
			server.FileDirectoryConfig{Backend: backend, File: server.FileConfig{Writable: true}})
		require.NoError(t, err)
	})
	dirs := make([]*filetransfer.Directory, clients)
	for i := range dirs {
		dirs[i] = filetransfer.NewDirectory(conformkit.NewClient(t, url), root)
	}
	wd := chaoskit.NewWatchdog(t)
	defer wd.Close()
	ctx, cancel := chaoskit.OpCtx()
	defer cancel()
	setup, err := dirs[0].CreateDirectory(ctx, "target")
	require.NoError(t, err)

	// race runs f for every client at once and returns the number of those
	// that succeeded and the result of the last of them; the others fail
	// with one of the StatusCodes.
	race := func(what string, f func(i int) (*ua.NodeID, error), refused ...ua.StatusCode) (int, *ua.NodeID) {
		t.Helper()
		var (
			mu     sync.Mutex
			won    int
			result *ua.NodeID
			wg     sync.WaitGroup
		)
		start := make(chan struct{})
		for i := range clients {
			wg.Go(func() {
				<-start
				var n *ua.NodeID
				err := wd.Do(what, func() (err error) { n, err = f(i); return err })
				mu.Lock()
				defer mu.Unlock()
				if err == nil {
					won, result = won+1, n
					return
				}
				for _, sc := range refused {
					if errors.Is(err, sc) {
						return
					}
				}
				t.Errorf("%s: client %d: %v", what, i, err)
			})
		}
		close(start)
		wd.Wait(what, &wg)
		return won, result
	}

	for r := range rounds {
		name := fmt.Sprintf("file%d", r)
		won, file := race("CreateFile", func(i int) (*ua.NodeID, error) {
			o, _, err := dirs[i].CreateFile(ctx, name, false)
			if err != nil {
				return nil, err
			}
			return o.NodeID(), nil
		}, ua.StatusBadBrowseNameDuplicated, ua.StatusBadTooManyOperations)
		require.Equal(t, 1, won, "CreateFile")

		// Writers and readers of the file.
		var writes, reads atomic.Int64
		won, _ = race("write and read", func(i int) (*ua.NodeID, error) {
			o := dirs[i].File(file)
			o.Chunk = 100
			for n := range 10 {
				want := bytes.Repeat([]byte{byte('a' + i)}, 1000+i)
				switch err := o.WriteAll(ctx, want); {
				case err == nil:
					writes.Add(1)
				case !errors.Is(err, ua.StatusBadNotWritable):
					return nil, fmt.Errorf("write %d: %w", n, err)
				}
				got, err := o.ReadAll(ctx, 10_000)
				switch {
				case errors.Is(err, ua.StatusBadNotReadable):
					continue
				case err != nil:
					return nil, fmt.Errorf("read %d: %w", n, err)
				}
				reads.Add(1)
				if len(got) == 0 {
					continue // no writer has been there
				}
				if w := int(got[0] - 'a'); w < 0 || w >= clients || !bytes.Equal(got, bytes.Repeat(got[:1], 1000+w)) {
					return nil, fmt.Errorf("read %d: %d bytes that no writer wrote", n, len(got))
				}
			}
			return nil, nil
		})
		require.Equal(t, clients, won, "write and read")
		require.Positive(t, writes.Load())

		won, moved := race("MoveOrCopy", func(i int) (*ua.NodeID, error) {
			return dirs[i].MoveOrCopy(ctx, file, setup, false, fmt.Sprintf("moved%d", r))
		}, ua.StatusBadNotFound, ua.StatusBadBrowseNameDuplicated, ua.StatusBadTooManyOperations)
		require.Equal(t, 1, won, "MoveOrCopy")

		// Everything open on the file is closed: it can be deleted.
		if r%2 == 0 {
			won, _ = race("Delete", func(i int) (*ua.NodeID, error) {
				return nil, dirs[i].Directory(setup).Delete(ctx, moved)
			}, ua.StatusBadNotFound, ua.StatusBadTooManyOperations)
			require.Equal(t, 1, won, "Delete")
		}

		// The address space and the storage agree.
		entries, err := dirs[r%clients].Directory(setup).Entries(ctx)
		require.NoError(t, err)
		stored, err := backend.ReadDir("target")
		require.NoError(t, err)
		var inModel, inBackend []string
		for _, e := range entries {
			inModel = append(inModel, e.Name)
		}
		for _, e := range stored {
			inBackend = append(inBackend, e.Name)
		}
		require.ElementsMatch(t, inBackend, inModel)
		require.Len(t, inModel, r/2+r%2)
		top, err := dirs[0].Entries(ctx)
		require.NoError(t, err)
		require.Len(t, top, 1, "only the directory is left")
		require.Nil(t, srv.Node(file), "the node of the moved file is gone")
	}
}
