package toolguard

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"time"
)

type RunResult struct {
	Output           string
	OutputTruncated  bool
	ExitCode         int
	TimedOut         bool
	MemoryKilled     bool
	KilledByCgroup   bool
	PeakMemoryBytes  int64
	MemoryLimitBytes int64
	Err              error
}

func Run(ctx context.Context, cfg Config, cmd *exec.Cmd) RunResult {
	cfg = cfg.withDefaults()
	scope := newCgroupScope(cfg.MemoryLimitBytes(), cfg.PidsLimit)
	if scope != nil {
		defer scope.Cleanup()
	}
	return run(ctx, cfg, cmd, scope, 0, nil)
}

func run(ctx context.Context, cfg Config, cmd *exec.Cmd, scope *cgroupScope, group int, stream io.Writer) RunResult {
	res := RunResult{ExitCode: -1, MemoryLimitBytes: cfg.MemoryLimitBytes()}
	if err := ctx.Err(); err != nil {
		res.Err, res.TimedOut = err, errors.Is(err, context.DeadlineExceeded)
		return res
	}
	if group == 0 {
		setProcessGroup(cmd)
	}

	r, w, err := os.Pipe()
	if err != nil {
		res.Err = err
		return res
	}
	defer r.Close()
	defer w.Close()
	cmd.Stdout, cmd.Stderr = w, w
	cmd.WaitDelay = time.Second
	cmd, err = startCommand(cmd, scope)
	if scope != nil {
		scope.CloseFD()
	}
	if err != nil {
		res.Err = err
		return res
	}
	_ = w.Close()

	capture := newOutputCapture(cfg.MaxOutputBytes, stream)
	drained := make(chan struct{})
	go func() {
		_, _ = io.Copy(capture, r)
		close(drained)
	}()
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()

	root := cmd.Process.Pid
	groupID := root
	if group != 0 {
		groupID = group
	}
	var samples <-chan time.Time
	if res.MemoryLimitBytes > 0 && (scope == nil || !scope.active) && watchdogAvailable() {
		ticker := time.NewTicker(cfg.PollInterval)
		defer ticker.Stop()
		samples = ticker.C
	}
	kill := func(exited bool) {
		if scope != nil && scope.active {
			scope.Kill()
		}
		if group == 0 {
			if runtime.GOOS == "windows" && exited {
				return
			}
			killProcessGroup(cmd.Process)
		} else if scope == nil || !scope.active {
			_, pids, _ := readProcessTreeMemory(root, groupID, group)
			killProcessIDs(pids)
			_ = cmd.Process.Kill()
		}
	}

	var overSince time.Time
wait:
	for {
		select {
		case res.Err = <-waited:
			kill(true)
			break wait
		case <-ctx.Done():
			res.TimedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
			kill(false)
			<-waited
			res.Err = ctx.Err()
			break wait
		case now := <-samples:
			used, pids, ok := readProcessTreeMemory(root, groupID, group)
			if !ok || used <= res.MemoryLimitBytes {
				overSince = time.Time{}
				continue
			}
			res.PeakMemoryBytes = max(res.PeakMemoryBytes, used)
			if overSince.IsZero() {
				overSince = now
			}
			if used-res.MemoryLimitBytes >= res.MemoryLimitBytes/4 || now.Sub(overSince) >= cfg.Grace {
				res.MemoryKilled = true
				if group == 0 {
					killProcessIDs(pids)
				}
				kill(false)
				res.Err = <-waited
				break wait
			}
		}
	}
	res.KilledByCgroup = scope != nil && scope.active && scope.OOMKilled()
	res.MemoryKilled = res.MemoryKilled || res.KilledByCgroup
	if res.MemoryKilled {
		res.TimedOut = false
	}
	res.ExitCode = cmd.ProcessState.ExitCode()

	drainTimer := time.NewTimer(time.Second)
	defer drainTimer.Stop()
	select {
	case <-drained:
	case <-drainTimer.C:
		_ = r.Close()
		<-drained
	}
	res.Output, res.OutputTruncated = capture.output(), capture.truncated
	return res
}

func FormatMemoryKilled(peakBytes, limitBytes int64, byCgroup bool) string {
	const mib = 1 << 20
	if byCgroup {
		return fmt.Sprintf("[command killed: memory limit exceeded (cgroup cap %d MiB; reduce memory usage or adjust %s)]", limitBytes/mib, EnvToolMemoryLimitMB)
	}
	return fmt.Sprintf("[command killed: memory limit exceeded (sampled %.1f MiB, limit %d MiB; reduce memory usage or adjust %s)]", float64(peakBytes)/mib, limitBytes/mib, EnvToolMemoryLimitMB)
}
