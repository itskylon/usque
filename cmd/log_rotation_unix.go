//go:build darwin || linux

package cmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"

	"github.com/Diniboy1123/usque/internal"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

var managedBackground bool

func init() {
	cobra.OnInitialize(func() {
		args := os.Args[1:]
		if len(args) != 7 {
			return
		}
		port, err := strconv.Atoi(args[6])
		if err != nil || !slices.Equal(args, backgroundArgs(args[1], port)) {
			return
		}
		if dir, err := controlDir(); err == nil {
			managedBackground = monitorBackgroundLog(dir, port)
		}
	})
}

// Only take ownership of the two descriptors that startBackground opened.
// The same check works after exec, without trusting inherited environment flags.
func monitorBackgroundLog(dir string, port int) bool {
	path := filepath.Join(dir, fmt.Sprintf("socks-%d.log", port))
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	for _, stream := range []*os.File{os.Stdout, os.Stderr} {
		if st, err := stream.Stat(); err != nil || !os.SameFile(fi, st) {
			return false
		}
	}
	internal.InstallLogTZStamp(&backgroundLog{path: path, size: fi.Size(), limit: 10 << 20})
	return true
}

// The timestamp writer serializes Write calls from stdlib and gVisor.
type backgroundLog struct {
	path        string
	size, limit int64
}

func (w *backgroundLog) Write(p []byte) (int, error) {
	line := maskLog(string(p))
	if w.size > 0 && w.size+int64(len(line)) > w.limit {
		if err := w.rotate(); err != nil {
			// Keep logging on the original descriptor if the disk is full.
			_, _ = fmt.Fprintln(os.Stderr, "Log rotation failed:", err)
		}
		w.size = 0
	}
	n, err := os.Stderr.WriteString(line)
	w.size += int64(n)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *backgroundLog) rotate() error {
	tmp, err := os.CreateTemp(filepath.Dir(w.path), ".log-")
	if err != nil {
		return err
	}
	defer func() { _ = tmp.Close(); _ = os.Remove(tmp.Name()) }()
	for i := 3; i > 1; i-- {
		if err := os.Rename(fmt.Sprintf("%s.%d", w.path, i-1), fmt.Sprintf("%s.%d", w.path, i)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := os.Rename(w.path, w.path+".1"); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), w.path); err != nil {
		_ = os.Rename(w.path+".1", w.path)
		return err
	}
	// Keep stdout/stderr pointing at the current file across usque restart.
	for _, fd := range []int{2, 1} {
		if err := unix.Dup2(int(tmp.Fd()), fd); err != nil {
			return err
		}
	}
	return nil
}
