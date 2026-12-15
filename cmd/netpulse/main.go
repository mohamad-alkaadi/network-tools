// Command netpulse is a local home-network assessment tool.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"netpulse/internal/bench"
	"netpulse/internal/platform"
	"netpulse/internal/report"
	"netpulse/internal/server"
	"netpulse/internal/store"
	"netpulse/internal/tables"
)

func main() {
	debug.SetMemoryLimit(40 << 20)
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	port := flag.Int("port", 8080, "dashboard port")
	headless := flag.Bool("headless", false, "do not open a web browser")
	watchdog := flag.Bool("watchdog", false, "log outages in the background")
	noScan := flag.Bool("no-lan-scan", false, "do not sweep or port-scan other devices (use on networks you do not manage)")
	once := flag.String("report", "", "run one full scan, write a PDF to this file and exit")
	data := flag.String("data", filepath.Join(dir, "netpulse"), "directory for the database and pairing token")
	update := flag.Bool("update-db", false, "download fresh provider and device-maker tables into the data directory and exit")
	version := flag.Bool("version", false, "print the version")
	flag.Parse()
	if *version {
		fmt.Println("netpulse", report.Version)
		return
	}
	if *update {
		if err := updateTables(*data); err != nil {
			log.Fatal(err)
		}
		return
	}
	if err := run(*data, *port, *headless, *watchdog, !*noScan, *once); err != nil {
		log.Fatal(err)
	}
}

func updateTables(dir string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Println("Downloading from", tables.ASNSource, "and", tables.OUISource)
	err := tables.Update(ctx, tables.Options{Dir: dir})
	for _, t := range tables.Status() {
		source := "built in"
		if t.Downloaded {
			source = "downloaded"
		}
		fmt.Printf("%s: %d entries, %s %s\n", t.Name, t.Records, source, t.Date.Format("2006-01-02"))
	}
	return err
}

// pairingToken is stored so paired phones keep working after a restart.
func pairingToken(path string) (string, error) {
	if b, err := os.ReadFile(path); err == nil {
		if t := strings.TrimSpace(string(b)); len(t) == 32 {
			return t, nil
		}
	}
	b := make([]byte, 16)
	rand.Read(b)
	t := hex.EncodeToString(b)
	return t, os.WriteFile(path, []byte(t+"\n"), 0o600)
}

func run(dir string, port int, headless, watchdog, lanScan bool, once string) error {
	if port < 1 || port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tables.Load(dir)
	st, err := store.Open(filepath.Join(dir, "netpulse.db"))
	if err != nil {
		return fmt.Errorf("opening the database: %w", err)
	}
	defer st.Close()
	token, err := pairingToken(filepath.Join(dir, "token"))
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	app := server.New(ctx, st, server.Config{Port: port, Token: token, LANScan: lanScan, DataDir: dir})

	if once != "" {
		sc, err := app.Scan(ctx, bench.SectionKeys)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(once, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		if err := report.Build(f, sc, report.Options{}); err != nil {
			f.Close()
			return err
		}
		fmt.Println(sc.Verdict, "-", once)
		return f.Close()
	}

	l, err := net.Listen("tcp", ":"+strconv.Itoa(port))
	if err != nil {
		return fmt.Errorf("port %d is not available (try --port): %w", port, err)
	}
	app.RestoreWatchdog(watchdog)
	defer app.SetWatchdog(false)
	srv := &http.Server{Handler: app.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 60 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10}
	url := "http://localhost:" + strconv.Itoa(port)
	fmt.Println("NetPulse is running at", url)
	if !headless {
		if err := platform.OpenBrowser(url); err != nil {
			fmt.Println("Open that address in your browser.")
		}
	}
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		srv.Shutdown(c)
	}()
	if err := srv.Serve(server.LimitListener(l)); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
