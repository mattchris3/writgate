package audit

import (
	"bytes"
	"context"
	"crypto/tls"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// PostgresSchema creates the tables of a log in Postgres.
//
//go:embed postgres.sql
var PostgresSchema string

const (
	logTable         = "writgate_log"
	checkpointsTable = "writgate_checkpoints"

	// writeWait is how long a record that must be stored is tried, long
	// enough for a database that has gone to sleep. quickWait is for one
	// that can wait, and for one try.
	writeWait = 10 * time.Second
	quickWait = 3 * time.Second
	// OpenWait is how long to wait for a database that is starting, or for
	// another writgate to let go of the log.
	OpenWait = 30 * time.Second
	// pause is between two tries.
	pause = 250 * time.Millisecond
	// closeWait is how long saying goodbye to the server may take.
	closeWait = time.Second
)

// Postgres keeps a log and its checkpoints in two tables of a database. It
// only ever adds rows. It isn't safe for concurrent use; the Log takes turns.
//
// A lost connection is made again. What was written last says whether the
// line that was on its way arrived.
type Postgres struct {
	config *pgx.ConnConfig
	conn   *pgx.Conn // nil when it is lost
	log    pgTable
	checks pgTable
}

// pgTable is a Sink.
type pgTable struct {
	p    *Postgres
	name string
	last []byte // the newest line known to be stored
	// doubt says that the connection was lost since, so the newest line in
	// the table may be another one.
	doubt bool
}

// ParsePostgresURL reads a connection URL. What it leaves out comes from
// PGPASSWORD and the other variables psql knows.
func ParsePostgresURL(url string) (*pgx.ConnConfig, error) {
	c, err := pgx.ParseConfig(url)
	if err != nil {
		return nil, err // without the password
	}
	c.ConnectTimeout = quickWait
	// Every statement stands alone, so none is left behind by a lost
	// connection or a pooler.
	c.DefaultQueryExecMode = pgx.QueryExecModeExec
	if c.RuntimeParams["application_name"] == "" {
		c.RuntimeParams["application_name"] = "writgate"
	}
	return c, nil
}

// OpenPostgres connects to a log and takes its lock, so that two writgates
// can't write one log. It waits up to the given time for either.
func OpenPostgres(ctx context.Context, config *pgx.ConnConfig, wait time.Duration) (*Postgres, error) {
	p := &Postgres{config: config}
	p.log = pgTable{p: p, name: logTable}
	p.checks = pgTable{p: p, name: checkpointsTable}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	err := again(ctx, p.connect)
	for _, t := range []*pgTable{&p.log, &p.checks} {
		if err == nil {
			t.last, err = p.newest(ctx, t.name)
			t.doubt = false
		}
		if err == nil && t.last != nil && !isRecord(t.last) {
			err = errNotAuditLog
		}
	}
	if err != nil {
		p.drop()
		if missingTable(err) {
			err = errors.New("the audit log's tables aren't there, or this login can't see them: create them with `writgate audit schema`")
		}
		return nil, fmt.Errorf("open audit log in Postgres: %w", err)
	}
	return p, nil
}

// Log is the table with the records. Closing it closes the connection.
func (p *Postgres) Log() Sink { return &p.log }

// Checkpoints is the table with the checkpoints.
func (p *Postgres) Checkpoints() Sink { return &p.checks }

// Warnings says what about the database makes the log easier to tamper with
// than it has to be.
func (p *Postgres) Warnings(ctx context.Context) []string {
	var out []string
	var canChange bool
	err := p.conn.QueryRow(ctx, `SELECT bool_or(has_table_privilege(t, 'UPDATE') OR has_table_privilege(t, 'DELETE') OR has_table_privilege(t, 'TRUNCATE'))
		FROM unnest(ARRAY[$1, $2]::text[]) t`, logTable, checkpointsTable).Scan(&canChange)
	if err != nil {
		out = append(out, "what this login may do to the audit log could not be checked: "+err.Error())
	} else if canChange {
		out = append(out, "this login can change or delete audit records; give writgate one that has only SELECT and INSERT")
	}
	if _, encrypted := p.conn.PgConn().Conn().(*tls.Conn); !encrypted && !local(p.config.Host) {
		out = append(out, "the connection to the audit log is not encrypted; add sslmode=verify-full to its URL")
	}
	return out
}

func local(host string) bool {
	ip := net.ParseIP(host)
	return strings.HasPrefix(host, "/") || host == "localhost" || ip != nil && ip.IsLoopback()
}

// errLocked is a log that another writgate, or an earlier connection of this
// one, holds.
var errLocked = errors.New("it is in use by another writgate: one log has one writer")

// connect makes the connection and takes the lock, which the server gives up
// when the connection ends.
func (p *Postgres) connect(ctx context.Context) error {
	p.drop()
	conn, err := pgx.ConnectConfig(ctx, p.config)
	if err != nil {
		return err
	}
	p.conn = conn
	// A server that isn't told that this side is gone should notice soon, or
	// it would hold on to the lock. "Stored" has to mean on the disk.
	var got bool
	err = conn.QueryRow(ctx, `SELECT pg_try_advisory_lock(hashtextextended('writgate ' || $1::regclass::oid, 0))
		FROM (SELECT set_config('tcp_keepalives_idle', '10', false), set_config('tcp_keepalives_interval', '5', false), set_config('tcp_keepalives_count', '3', false),
			CASE current_setting('synchronous_commit') WHEN 'off' THEN set_config('synchronous_commit', 'on', false) END) AS settings`, logTable).Scan(&got)
	if err == nil && !got {
		err = errLocked
	}
	if err != nil {
		p.drop()
	}
	return err
}

// drop gives up the connection. What was on its way may have arrived.
func (p *Postgres) drop() {
	p.log.doubt, p.checks.doubt = true, true
	if p.conn == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), closeWait)
	defer cancel()
	_ = p.conn.Close(ctx)
	p.conn = nil
}

func (p *Postgres) newest(ctx context.Context, table string) ([]byte, error) {
	var line []byte
	err := p.conn.QueryRow(ctx, "SELECT line FROM "+table+" ORDER BY seq DESC LIMIT 1").Scan(&line)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return line, err
}

// Last implements Sink.
func (t *pgTable) Last() []byte { return t.last }

// Write implements Sink.
func (t *pgTable) Write(line []byte, durable bool) error {
	wait := quickWait
	if durable {
		wait = writeWait
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	return again(ctx, func(ctx context.Context) error { return t.write(ctx, line) })
}

func (t *pgTable) write(ctx context.Context, line []byte) error {
	p := t.p
	if p.conn == nil {
		if err := p.connect(ctx); err != nil {
			return err
		}
	}
	if t.doubt {
		newest, err := p.newest(ctx, t.name)
		switch {
		case err != nil:
			p.drop()
			return err
		case bytes.Equal(newest, line):
			t.last, t.doubt = line, false
			return nil
		case !bytes.Equal(newest, t.last):
			return errChanged
		}
		t.doubt = false
	}
	seq, _ := recordSeq(line)
	if _, err := p.conn.Exec(ctx, "INSERT INTO "+t.name+" (seq, line) VALUES ($1, $2)", int64(seq), string(line)); err != nil {
		p.drop()
		return err
	}
	t.last = line
	return nil
}

var errChanged = errors.New("the log in the database is not the one this writgate wrote: something else has written to it or removed records")

// Close implements Sink.
func (t *pgTable) Close() error {
	if t.name == logTable {
		t.p.drop()
	}
	return nil
}

// again calls f until it succeeds, fails for good or time is up. Each try is
// short, so a connection that went dead doesn't use up all the time.
func again(ctx context.Context, f func(context.Context) error) error {
	for {
		try, cancel := context.WithTimeout(ctx, quickWait)
		err := f(try)
		cancel()
		if err == nil || !passing(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: %w", ErrUnavailable, err)
		case <-time.After(pause):
		}
	}
}

// passing reports whether an error can go away by itself.
func passing(err error) bool {
	if errors.Is(err, errChanged) {
		return false
	}
	var pg *pgconn.PgError
	if !errors.As(err, &pg) {
		return true // no answer from the server
	}
	switch pg.Code[:2] {
	case "22", "23", "42", "P0": // bad data, a row that is there, no such table or not allowed, refused by a trigger
		return false
	}
	return true
}

func missingTable(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && (pg.Code == "42P01" || pg.Code == "3F000")
}

// PostgresReader reads a log in Postgres as it was at one moment. It only
// reads, so it can be used while writgate is serving.
type PostgresReader struct {
	conn *pgx.Conn
}

// ReadPostgres connects to a log to read it.
func ReadPostgres(ctx context.Context, config *pgx.ConnConfig) (*PostgresReader, error) {
	conn, err := pgx.ConnectConfig(ctx, config)
	if err == nil {
		_, err = conn.Exec(ctx, "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
	}
	if err != nil {
		if conn != nil {
			_ = conn.Close(ctx)
		}
		return nil, fmt.Errorf("open audit log in Postgres: %w", err)
	}
	return &PostgresReader{conn: conn}, nil
}

// Log returns the records, one on each line. Read it to its end before the
// checkpoints.
func (r *PostgresReader) Log() io.Reader { return &rowReader{conn: r.conn, table: logTable} }

// Checkpoints returns the checkpoints, one on each line.
func (r *PostgresReader) Checkpoints() io.Reader {
	return &rowReader{conn: r.conn, table: checkpointsTable}
}

// Close ends the connection.
func (r *PostgresReader) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), closeWait)
	defer cancel()
	return r.conn.Close(ctx)
}

// rowReader is the lines of a table, each ended by a newline.
type rowReader struct {
	conn  *pgx.Conn
	table string
	rows  pgx.Rows
	rest  []byte
}

func (r *rowReader) Read(p []byte) (int, error) {
	if r.rows == nil {
		rows, err := r.conn.Query(context.Background(), "SELECT line FROM "+r.table+" ORDER BY seq")
		if err != nil {
			return 0, err
		}
		r.rows = rows
	}
	for len(r.rest) == 0 {
		if !r.rows.Next() {
			if err := r.rows.Err(); err != nil {
				return 0, err
			}
			return 0, io.EOF
		}
		var line string
		if err := r.rows.Scan(&line); err != nil {
			return 0, err
		}
		r.rest = append([]byte(line), '\n')
	}
	n := copy(p, r.rest)
	r.rest = r.rest[n:]
	return n, nil
}

// PostgresSource is the records of a log in Postgres.
type PostgresSource struct{ Config *pgx.ConnConfig }

// Open implements Source.
func (s PostgresSource) Open() (io.ReadCloser, error) {
	r, err := ReadPostgres(context.Background(), s.Config)
	if err != nil {
		return nil, err
	}
	return struct {
		io.Reader
		io.Closer
	}{r.Log(), r}, nil
}
