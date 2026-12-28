package audit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// testDB is a schema of its own in the database at WRITGATE_TEST_POSTGRES_URL,
// whose login has to be allowed to create logins.
type testDB struct {
	owner *pgx.Conn
	url   *url.URL // for a login that can only add
}

func newTestDB(t *testing.T) *testDB {
	t.Helper()
	raw := os.Getenv("WRITGATE_TEST_POSTGRES_URL")
	if raw == "" {
		t.Skip("WRITGATE_TEST_POSTGRES_URL is not set")
	}
	ctx := context.Background()
	owner, err := pgx.Connect(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("log_%d", time.Now().UnixNano())
	db := &testDB{owner: owner}
	db.exec(t, "CREATE SCHEMA "+name)
	db.exec(t, "SET search_path = "+name)
	db.exec(t, PostgresSchema)
	db.exec(t, PostgresSchema) // running it again does no harm
	db.exec(t, "CREATE ROLE "+name+" LOGIN PASSWORD 'only-adds-0123'")
	db.exec(t, "ALTER ROLE "+name+" SET search_path = "+name)
	db.exec(t, "GRANT USAGE ON SCHEMA "+name+" TO "+name)
	db.exec(t, "GRANT SELECT, INSERT ON writgate_log, writgate_checkpoints TO "+name)
	db.url, _ = url.Parse(raw)
	db.url.User = url.UserPassword(name, "only-adds-0123")
	t.Cleanup(func() {
		db.exec(t, "DROP SCHEMA "+name+" CASCADE")
		db.exec(t, "DROP ROLE "+name)
		_ = owner.Close(ctx)
	})
	return db
}

func (db *testDB) exec(t *testing.T, sql string) {
	t.Helper()
	if _, err := db.owner.Exec(context.Background(), sql, pgx.QueryExecModeSimpleProtocol); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func (db *testDB) config(t *testing.T, host string) *pgx.ConnConfig {
	t.Helper()
	u := *db.url
	if host != "" {
		u.Host = host
	}
	c, err := ParsePostgresURL(u.String())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (db *testDB) open(t *testing.T, host string, opts Options) *Log {
	t.Helper()
	p, err := OpenPostgres(context.Background(), db.config(t, host), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	opts.Checkpoints = p.Checkpoints()
	l, err := New(p.Log(), opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func (db *testDB) verify(t *testing.T) *Report {
	t.Helper()
	r, err := ReadPostgres(context.Background(), db.config(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	rep, err := Verify(r.Log(), r.Checkpoints())
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func denied(l *Log) error {
	_, err := l.Append(&Record{Type: TypeDenied, CallID: "c", Tool: "t", Error: "a\x00b \u2028 <&> é 💷 \xff"}, true)
	return err
}

func TestALogInPostgresGoesOnWhereItStopped(t *testing.T) {
	db := newTestDB(t)
	for range 2 {
		l := db.open(t, "", Options{Every: 2})
		for range 3 {
			if err := denied(l); err != nil {
				t.Fatal(err)
			}
		}
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if rep := db.verify(t); !rep.OK() || rep.Records != 6 || rep.Checkpointed != 6 {
		t.Errorf("report = %+v", rep)
	}
}

func TestWritgatesLoginCanOnlyAdd(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	l := db.open(t, "", Options{})
	_ = denied(l)
	_ = l.Close()
	p, err := OpenPostgres(ctx, db.config(t, ""), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Log().Close() }()
	if w := p.Warnings(ctx); len(w) != 0 {
		t.Errorf("warnings = %q", w)
	}
	for _, sql := range []string{"UPDATE writgate_log SET line = ''", "DELETE FROM writgate_log", "TRUNCATE writgate_log"} {
		if _, err := p.conn.Exec(ctx, sql); err == nil {
			t.Errorf("writgate's login can %s", sql)
		}
		if _, err := db.owner.Exec(ctx, sql); err == nil {
			t.Errorf("the owner can %s by mistake", sql)
		}
	}
	if _, err := p.conn.Exec(ctx, "DROP TABLE writgate_log"); err == nil {
		t.Error("writgate's login can remove the table")
	}
}

func TestALoginThatCanChangeTheLogIsWarnedAbout(t *testing.T) {
	db := newTestDB(t)
	db.exec(t, "GRANT DELETE ON writgate_checkpoints TO "+db.url.User.Username())
	p, err := OpenPostgres(context.Background(), db.config(t, ""), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Log().Close() }()
	if w := p.Warnings(context.Background()); len(w) != 1 || !strings.Contains(w[0], "can change or delete") {
		t.Errorf("warnings = %q", w)
	}
}

func TestOneLogInPostgresHasOneWriter(t *testing.T) {
	db, other := newTestDB(t), newTestDB(t)
	first := db.open(t, "", Options{})
	other.open(t, "", Options{}) // another log in the same database
	if _, err := OpenPostgres(context.Background(), db.config(t, ""), time.Second); err == nil || !strings.Contains(err.Error(), "in use by another writgate") {
		t.Fatalf("a second writer: %v", err)
	}
	// It gets the log when the first one stops in time.
	time.AfterFunc(500*time.Millisecond, func() { _ = first.Close() })
	db.open(t, "", Options{})
}

func TestTamperingInPostgresIsFound(t *testing.T) {
	for name, sql := range map[string]string{
		"changed":     "UPDATE writgate_log SET line = replace(line, '\"tool\":\"t\"', '\"tool\":\"u\"') WHERE seq = 2",
		"removed":     "DELETE FROM writgate_log WHERE seq = 2",
		"cut short":   "DELETE FROM writgate_log WHERE seq > 2",
		"swapped":     "UPDATE writgate_log SET seq = CASE seq WHEN 2 THEN 30 ELSE 20 END WHERE seq IN (2, 3)",
		"a line more": "INSERT INTO writgate_log VALUES (5, 'x')",
	} {
		t.Run(name, func(t *testing.T) {
			db := newTestDB(t)
			l := db.open(t, "", Options{})
			for range 4 {
				_ = denied(l)
			}
			_ = l.Close()
			if !db.verify(t).OK() {
				t.Fatal("not intact to begin with")
			}
			db.exec(t, "ALTER TABLE writgate_log DISABLE TRIGGER ALL")
			db.exec(t, sql)
			if rep := db.verify(t); rep.OK() {
				t.Error("not noticed")
			}
		})
	}
}

// line is a network that can be cut.
type line struct {
	net.Listener
	to string

	mu        sync.Mutex
	cut       bool
	noAnswers bool // what is sent arrives, what comes back is lost
	conns     []net.Conn
}

func newLine(t *testing.T, to string) *line {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &line{Listener: ln, to: to}
	t.Cleanup(func() { _ = ln.Close(); l.hangUp() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			l.mu.Lock()
			up, err := net.Dial("tcp", l.to)
			if l.cut || err != nil {
				_ = c.Close()
				l.mu.Unlock()
				continue
			}
			l.conns = append(l.conns, c, up)
			l.mu.Unlock()
			go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
			go func() {
				buf := make([]byte, 4096)
				for {
					n, err := up.Read(buf)
					l.mu.Lock()
					lost := l.noAnswers
					l.mu.Unlock()
					if lost || err != nil {
						_ = c.Close()
						return
					}
					_, _ = c.Write(buf[:n])
				}
			}()
		}
	}()
	return l
}

func (l *line) hangUp() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.conns {
		_ = c.Close()
	}
	l.conns = nil
}

func (l *line) set(cut, noAnswers bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.cut, l.noAnswers = cut, noAnswers
}

func TestALostConnectionIsMadeAgain(t *testing.T) {
	db := newTestDB(t)
	wire := newLine(t, db.url.Host)
	l := db.open(t, wire.Addr().String(), Options{Every: 3})
	for i := range 10 {
		if err := denied(l); err != nil {
			t.Fatalf("record %d: %v", i+1, err)
		}
		wire.hangUp() // as when the database goes to sleep
	}
	_ = l.Close()
	if rep := db.verify(t); !rep.OK() || rep.Records != 10 || rep.Checkpointed != 10 {
		t.Errorf("report = %+v", rep)
	}
}

func TestARecordWhoseAnswerIsLostIsThereOnce(t *testing.T) {
	db := newTestDB(t)
	wire := newLine(t, db.url.Host)
	l := db.open(t, wire.Addr().String(), Options{})
	if err := denied(l); err != nil {
		t.Fatal(err)
	}
	wire.set(true, true)
	seq, err := l.Append(&Record{Type: TypeIntent, CallID: "a", Tool: "t"}, true)
	if !Kept(err) || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Append = %d, %v", seq, err)
	}
	if n := db.verify(t).Records; n != 2 {
		t.Fatalf("the record arrived %d times; the test needs it to", n-1)
	}
	if err := denied(l); err == nil || Kept(err) {
		t.Errorf("a new call while the database is gone: %v", err)
	}
	wire.set(false, false)
	if _, err := l.Append(&Record{Type: TypeOutcome, CallID: "a", IntentSeq: seq, Tool: "t", Result: ResultNotSent}, true); err != nil {
		t.Fatal(err)
	}
	if rep := db.verify(t); !rep.OK() || rep.Records != 3 || len(rep.Unknown) != 0 {
		t.Errorf("report = %+v", rep)
	}
}

func TestALogThatChangedMeanwhileStopsWritgate(t *testing.T) {
	db := newTestDB(t)
	wire := newLine(t, db.url.Host)
	l := db.open(t, wire.Addr().String(), Options{})
	_ = denied(l)
	wire.hangUp()
	time.Sleep(200 * time.Millisecond) // the server notices, and gives up the lock
	second := db.open(t, "", Options{})
	if err := denied(second); err != nil {
		t.Fatal(err)
	}
	_ = second.Close()
	if err := denied(l); err == nil || errors.Is(err, ErrUnavailable) || l.Err() == nil {
		t.Errorf("the first writgate goes on: %v", err)
	}
	if rep := db.verify(t); !rep.OK() || rep.Records != 2 {
		t.Errorf("report = %+v", rep)
	}
}

func TestADatabaseWithoutTheTablesIsExplained(t *testing.T) {
	db := newTestDB(t)
	db.exec(t, "DROP TABLE writgate_log")
	start := time.Now()
	_, err := OpenPostgres(context.Background(), db.config(t, ""), 20*time.Second)
	if err == nil || !strings.Contains(err.Error(), "writgate audit schema") || time.Since(start) > 5*time.Second {
		t.Errorf("after %s: %v", time.Since(start), err)
	}
}

func TestThePasswordIsNotInErrors(t *testing.T) {
	if _, err := ParsePostgresURL("postgres://w:hunter2hunter2@host:bad/db"); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("a bad URL: %v", err)
	}
	c, err := ParsePostgresURL("postgres://w:hunter2hunter2@127.0.0.1:1/db")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenPostgres(context.Background(), c, time.Second); err == nil || !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("no server: %v", err)
	}
}
