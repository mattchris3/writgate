package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/jackc/pgx/v5"

	"github.com/mattchris3/writgate/internal/audit"
)

// auditURLEnv holds the database of a log in Postgres. The URL has a
// password in it, so like the keys it is only ever read from the
// environment.
const auditURLEnv = "WRITGATE_AUDIT_POSTGRES_URL"

// auditPlace is where an audit log and its checkpoints are: in two files, or
// in a database.
type auditPlace struct {
	path, checkpoints string
	db                *pgx.ConnConfig // or nil for files
}

// postgresFlag adds --audit-postgres to a command.
func postgresFlag(fs *flag.FlagSet) *bool {
	return fs.Bool("audit-postgres", false, "keep the audit log in the Postgres database at "+auditURLEnv+" instead of a file")
}

// placeAudit works out where the log is. path and checkpoints are what the
// command was given, or "".
func placeAudit(postgres bool, path, checkpoints string) (auditPlace, error) {
	if postgres {
		if path != "" || checkpoints != "" {
			return auditPlace{}, errors.New("--audit-postgres can't be combined with a file for the audit log or its checkpoints: there is one log")
		}
		url := os.Getenv(auditURLEnv)
		if url == "" {
			return auditPlace{}, fmt.Errorf("--audit-postgres needs the database in %s, as postgres://login:password@host/database", auditURLEnv)
		}
		db, err := audit.ParsePostgresURL(url)
		if err != nil {
			return auditPlace{}, fmt.Errorf("%s: %w", auditURLEnv, err)
		}
		return auditPlace{db: db}, nil
	}
	if path == "" {
		path = defaultAuditLog
	}
	if checkpoints == "" {
		checkpoints = checkpointsPath(path)
	}
	return auditPlace{path: path, checkpoints: checkpoints}, nil
}

// String names the log for people. It never shows the password.
func (a auditPlace) String() string {
	if a.db != nil {
		return fmt.Sprintf("Postgres database %s on %s", a.db.Database, a.db.Host)
	}
	return a.path
}

// secrets are the values of the place that must stay out of the log.
func (a auditPlace) secrets() []string {
	if a.db != nil && a.db.Password != "" {
		return []string{a.db.Password}
	}
	return nil
}

// source reads the log's records.
func (a auditPlace) source() audit.Source {
	if a.db != nil {
		return audit.PostgresSource{Config: a.db}
	}
	return audit.File(a.path)
}

// exists returns an error if there is no log yet. A command that settles
// calls shouldn't create one just to find it empty.
func (a auditPlace) exists() error {
	if a.db != nil {
		return nil // opening it never creates it
	}
	if _, err := os.Stat(a.path); err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	return nil
}

// open opens the log and its checkpoints for writing.
func (a auditPlace) open(ctx context.Context, opts audit.Options, logger *slog.Logger) (*audit.Log, error) {
	var sink audit.Sink
	if a.db != nil {
		p, err := audit.OpenPostgres(ctx, a.db, audit.OpenWait)
		if err != nil {
			return nil, err
		}
		for _, w := range p.Warnings(ctx) {
			logger.Warn(w)
		}
		sink, opts.Checkpoints = p.Log(), p.Checkpoints()
	} else {
		file, err := audit.OpenFile(a.path)
		if err != nil {
			return nil, err
		}
		checkpoints, err := audit.OpenFile(a.checkpoints)
		if err != nil {
			_ = file.Close()
			return nil, err
		}
		sink, opts.Checkpoints = file, checkpoints
	}
	log, err := audit.New(sink, opts)
	if err != nil {
		_, _ = opts.Checkpoints.Close(), sink.Close()
		return nil, fmt.Errorf("%s: %w", a, err)
	}
	return log, nil
}

// quiet is the logger of commands that say all there is to say themselves.
func quiet(stderr io.Writer) *slog.Logger {
	return slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelError}))
}
