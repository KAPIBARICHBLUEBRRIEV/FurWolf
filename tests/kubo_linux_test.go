package tests

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	randv2 "math/rand/v2"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/archive"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/node"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/store"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/transport"
	"github.com/KAPIBARICHBLUEBRRIEV/FurWolf/internal/trust"
)

type daemon struct {
	bin, repo, peer string
	api             netip.AddrPort
	process         *exec.Cmd
}

// RU: command исключает пользовательский профиль, прокси и переменные внешних сервисов.
// EN: command excludes the user profile, proxies and external service variables.
func (d *daemon) command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, d.bin, args...)
	cmd.Env = []string{"HOME=" + d.repo, "IPFS_PATH=" + d.repo, "LIBP2P_FORCE_PNET=1", "IPFS_FD_MAX=2048", "GOMAXPROCS=2", "LIBP2P_TCP_MUX=false"}
	return cmd
}

// RU: run ограничивает длительность служебной команды и возвращает только стандартный вывод.
// EN: run bounds a control command and returns stdout only.
func (d *daemon) run(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := d.command(ctx, args...)
	var log bytes.Buffer
	cmd.Stderr = &log
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v: %v %s", args, err, log.String())
	}
	return strings.TrimSpace(string(out))
}

// RU: stop завершает процесс перед удалением репозитория, включая случай аварийного выхода теста.
// EN: stop reaps the process before repository cleanup, including on test failure.
func (d *daemon) stop() {
	if d.process != nil {
		d.process.Process.Kill()
		d.process.Wait()
		d.process = nil
	}
}

// RU: launch запускает отдельный тестовый узел без маршрутизации и проверяет его адреса.
// EN: launch starts a separate test node without routing and checks its addresses.
func launch(t *testing.T, bin, key string) *daemon {
	t.Helper()
	d := &daemon{bin: bin, repo: t.TempDir()}
	if d.run(t, "version", "--number") != "0.43.2" {
		t.Fatal("lab requires Kubo 0.43.2")
	}
	d.run(t, "init", "--profile=test", "--empty-repo")
	if err := os.WriteFile(filepath.Join(d.repo, "swarm.key"), []byte(key), 0600); err != nil {
		t.Fatal(err)
	}
	d.run(t, "config", "Routing.Type", "none")
	d.run(t, "config", "--json", "Version.SwarmCheckEnabled", "false")
	d.process = d.command(t.Context(), "daemon", "--routing=none")
	d.process.Stderr = os.Stderr
	if err := d.process.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.stop)
	const prefix = "/ip4/127.0.0.1/tcp/"
	for range 200 {
		raw, err := os.ReadFile(filepath.Join(d.repo, "api"))
		if err == nil && len(raw) > 0 {
			addr := strings.TrimSpace(string(raw))
			if !strings.HasPrefix(addr, prefix) {
				t.Fatal(addr)
			}
			d.api = netip.MustParseAddrPort("127.0.0.1:" + strings.TrimPrefix(addr, prefix))
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !d.api.IsValid() {
		t.Fatal("RPC startup timeout")
	}
	for _, addr := range strings.Fields(d.run(t, "id", "-f=<addrs>")) {
		if strings.HasPrefix(addr, prefix) {
			d.peer = addr
		} else if !strings.HasPrefix(addr, "/p2p-circuit") {
			t.Fatal(addr)
		}
	}
	if d.peer == "" || d.run(t, "swarm", "peers") != "" {
		t.Fatal("unexpected initial topology")
	}
	return d
}

// RU: connect проверяет единственного удалённого участника перед чтением.
// EN: connect verifies the sole remote participant before reading.
func (d *daemon) connect(t *testing.T, other *daemon) {
	d.run(t, "swarm", "connect", other.peer)
	if got := d.run(t, "swarm", "peers"); got != other.peer {
		t.Fatalf("unexpected peer %q vs %q", got, other.peer)
	}
}

// RU: disk складывает логические размеры файлов без округления до дисковых блоков.
// EN: disk sums logical file lengths without filesystem block rounding.
func disk(t *testing.T, root string) int64 {
	var n int64
	// RU: Учитываем обычные файлы и передаём ошибки обхода тесту.
	// EN: Count regular files and propagate walk errors to the test.
	err := filepath.WalkDir(root, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.Type().IsRegular() {
			info, err := e.Info()
			if err != nil {
				return err
			}
			n += info.Size()
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// RU: rss читает текущий объём резидентной памяти процесса в КиБ.
// EN: rss reads the process's current resident memory in KiB.
func rss(t *testing.T, pid int) int {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatal(err)
	}
	_, tail, _ := strings.Cut(string(raw), "VmRSS:")
	var n int
	if _, err := fmt.Sscan(tail, &n); err != nil {
		t.Fatal(err)
	}
	return n
}

// RU: TestKuboLab сравнивает прямой обмен с тремя процессами Kubo на одних данных.
// EN: TestKuboLab compares direct transfer with three Kubo processes using identical data.
func TestKuboLab(t *testing.T) {
	bin := os.Getenv("FURWOLF_IPFS")
	if bin == "" {
		t.Skip("set FURWOLF_IPFS to the absolute path of Kubo 0.43.2")
	}
	if !filepath.IsAbs(bin) {
		t.Fatal("absolute ipfs path required")
	}
	ctx := t.Context()
	a, b, c, direct := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	source := filepath.Join(a, "fixture")
	payload := make([]byte, 1<<20)
	stream := randv2.NewChaCha8([32]byte{})
	if _, err := io.ReadFull(stream, payload); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, payload, 0600); err != nil {
		t.Fatal(err)
	}
	item, err := archive.Save(a, "lab", source, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, 32)
	raw, err := trust.Export(item, true, seed, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	signer := hex.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	for _, root := range []string{b, c, direct} {
		if err := trust.SetGrant(root, signer, trust.Observation, "local", false); err != nil {
			t.Fatal(err)
		}
	}
	key := "/key/swarm/psk/1.0.0/\n/base16/\n" + fmt.Sprintf("%x", randomKey()) + "\n"
	one := launch(t, bin, key)
	cid := one.run(t, "add", "-Q", "--cid-version=1", "--hash=sha2-256", "--chunker=size-262144", "--raw-leaves=true", "--pin=true", source)
	t.Log("CID", cid)
	if cid != "bafybeifl4l2dysmqqdpjnmqdicwurldjhlxfknuctryxlrp7evzqaofhpq" {
		t.Fatal("fixture CID changed")
	}
	two := launch(t, bin, key)
	two.connect(t, one)
	provider := transport.Kubo{Address: two.api, CID: cid, Digest: item.Hash}
	if err := node.Fetch(ctx, b, raw, item.ID, item.Size, provider); err != nil {
		t.Fatal(err)
	}
	two.run(t, "pin", "add", cid)
	one.stop()
	for _, dir := range []string{a, one.repo} {
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
	}
	peer, stop := serve(t, transport.ShareOne(b, item.Hash))
	start := time.Now()
	if err := node.Fetch(ctx, direct, raw, item.ID, item.Size, peer); err != nil {
		t.Fatal(err)
	}
	t.Logf("direct %v profile=%d GoRSS=%d KiB", time.Since(start), disk(t, direct), rss(t, os.Getpid()))
	stop()
	three := launch(t, bin, key)
	three.connect(t, two)
	provider.Address = three.api
	baseline := three.run(t, "refs", "local")
	t.Log("baseline refs", baseline)
	before := disk(t, three.repo)
	start = time.Now()
	if err := node.Fetch(ctx, c, raw, item.ID, item.Size, provider); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	three.run(t, "pin", "add", cid)
	t.Logf("Kubo %v profile=%d repo=%d -> %d GoRSS=%d daemonRSS=%d KiB", elapsed, disk(t, c), before, disk(t, three.repo), rss(t, os.Getpid()), rss(t, three.process.Process.Pid))
	two.stop()
	// RU: Подменяем CID на другой корректный объект той же длины в локальном Kubo.
	// EN: Substitute another valid equal-length object in the local Kubo repository.
	bad := filepath.Join(t.TempDir(), "bad")
	payload[0] ^= 1
	if err := os.WriteFile(bad, payload, 0600); err != nil {
		t.Fatal(err)
	}
	payload[0] ^= 1
	provider.CID = three.run(t, "add", "-Q", "--cid-version=1", "--pin=false", bad)
	fresh := t.TempDir()
	if err := trust.SetGrant(fresh, signer, trust.Observation, "local", false); err != nil {
		t.Fatal(err)
	}
	if err := node.Fetch(ctx, fresh, raw, item.ID, item.Size, provider); !errors.Is(err, store.ErrIntegrity) {
		t.Fatalf("substitution: %v", err)
	}
	three.run(t, "pin", "rm", cid)
	three.run(t, "repo", "gc")
	if blocks := three.run(t, "refs", "local"); blocks != baseline {
		t.Fatal("blocks survived GC", blocks)
	}
	t.Log("Kubo after GC", disk(t, three.repo))
	three.stop()
	for _, root := range []string{c, direct} {
		f, err := trust.OpenTrusted(root, raw, item.ID)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(f)
		f.Close()
		if err != nil || !bytes.Equal(payload, got) {
			t.Fatal("offline mismatch", err)
		}
	}
	for _, dir := range []string{b, c, direct, two.repo, three.repo} {
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatal("cleanup failed")
		}
	}
}

// RU: randomKey создаёт общий секрет только на время одного опыта.
// EN: randomKey creates a shared secret for just one experiment.
func randomKey() []byte {
	key := make([]byte, 32)
	rand.Read(key)
	return key
}
