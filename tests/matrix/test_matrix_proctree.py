"""Process-tree discovery and idle sampling, against a fake psutil."""

from types import SimpleNamespace

from matrix import proctree

MB = 1024 * 1024


class FakeProc:
    def __init__(self, pid, name, rss_mb, cpu, children=(), exe="", cmdline=(), create_time=100.0):
        self.pid, self._name, self.rss_mb, self.cpu = pid, name, rss_mb, cpu
        self._children, self._exe, self._cmd, self._ct = list(children), exe, list(cmdline), create_time
        self.cpu_calls = 0
        self.terminated = self.killed = False

    def name(self): return self._name
    def exe(self): return self._exe
    def cmdline(self): return self._cmd
    def create_time(self): return self._ct
    def is_running(self): return not self.killed

    def children(self, recursive=False):
        out = []
        for c in self._children:
            out.append(c)
            if recursive:
                out += c.children(recursive=True)
        return out

    def memory_info(self): return SimpleNamespace(rss=int(self.rss_mb * MB))

    def cpu_percent(self, interval=None):
        self.cpu_calls += 1
        return 0.0 if self.cpu_calls == 1 else self.cpu

    def terminate(self): self.terminated = True
    def kill(self): self.killed = True


class FakePs:
    def __init__(self, procs):
        self.procs = procs

    def process_iter(self):
        return list(self.procs)

    def wait_procs(self, procs, timeout=None):
        gone = [p for p in procs if p.terminated and p._name != "stubborn"]
        return gone, [p for p in procs if p not in gone]


def tree():
    pg_child = FakeProc(12, "postgres", 30, 0.5)
    pg = FakeProc(11, "postgres", 40, 1.0, children=[pg_child])
    web = FakeProc(13, "WebKitWebProcess", 120, 2.0)
    api = FakeProc(10, "bolt-api", 60, 1.5, children=[pg])
    gui = FakeProc(20, "bolt", 200, 3.0, children=[web])
    orphan_pg = FakeProc(30, "postgres", 10, 0.0, cmdline=["postgres", "-D",
                                                         "/home/u/.local/share/app.sparcle.bolt.enterprise/pg"])
    other_pg = FakeProc(31, "postgres", 999, 50.0, cmdline=["postgres", "-D", "/var/lib/postgresql"])
    boltd = FakeProc(40, "boltd", 5, 0.0)  # Ubuntu's Thunderbolt daemon: not ours
    xvfb = FakeProc(50, "Xvfb", 50, 1.0)
    return [gui, web, api, pg, pg_child, orphan_pg, other_pg, boltd, xvfb]


def test_find_tree_includes_children_and_orphan_postgres_only():
    ps = FakePs(tree())
    found = {p.pid for p in proctree.find_app_processes(ps)}
    assert found == {20, 13, 10, 11, 12, 30}


def test_find_by_install_path_and_exe_suffix():
    p = FakeProc(60, "Boltex Helper", 10, 0, exe="/Applications/Boltex.app/Contents/MacOS/helper")
    q = FakeProc(61, "bolt.exe", 10, 0)
    ps = FakePs([p, q, FakeProc(62, "other", 1, 0, exe="/usr/bin/other")])
    found = {x.pid for x in proctree.find_app_processes(ps, install_paths=["/Applications/Boltex.app"])}
    assert found == {60, 61}


def test_mac_webkit_attributed_by_start_time():
    old = FakeProc(70, "com.apple.WebKit.WebContent", 50, 0, create_time=10)
    new = FakeProc(71, "com.apple.WebKit.WebContent", 50, 0, create_time=200)
    ps = FakePs([old, new, FakeProc(72, "bolt", 1, 0)])
    found = {x.pid for x in proctree.find_app_processes(ps, since=100, include_mac_webkit=True)}
    assert found == {71, 72}


def test_sample_sums_tree_and_reports_breakdown():
    ps = FakePs(tree())
    sleeps = []
    t = [0.0]

    def sleep(s):
        sleeps.append(s)
        t[0] += s

    r = proctree.sample(lambda: proctree.find_app_processes(ps), seconds=30, interval=5,
                        sleep=sleep, clock=lambda: t[0])
    assert len(r["samples"]) == 6
    # 200 + 120 + 60 + 40 + 30 + 10 MB
    assert r["idle_rss_mb_mean"] == 460.0 and r["idle_rss_mb_p95"] == 460.0
    # cpu: 3 + 2 + 1.5 + 1 + 0.5 + 0 (priming pass makes the first real sample count)
    assert r["idle_cpu_pct_mean"] == 8.0
    assert r["per_process"]["postgres"]["instances_max"] == 3
    assert r["per_process"]["postgres"]["rss_mb_mean"] == 80.0
    assert "Xvfb" not in r["process_names"] and "boltd" not in r["process_names"]
    assert sleeps == [5] * 6  # priming + 5 gaps


def test_sample_late_process_is_primed_not_counted():
    procs = [FakeProc(1, "bolt", 100, 4.0)]
    late = FakeProc(2, "bolt-api", 50, 10.0)
    n = [0]

    def finder():
        n[0] += 1
        return procs + ([late] if n[0] >= 3 else [])

    r = proctree.sample(finder, seconds=3, interval=1, sleep=lambda s: None, clock=lambda: 0.0)
    cpu = [s["cpu_pct"] for s in r["samples"]]
    assert cpu == [4.0, 4.0, 14.0]  # late process primed on its first sighting
    assert r["per_process"]["bolt-api"]["rss_mb_mean"] == round((0 + 50 + 50) / 3, 1)


def test_percentile_nearest_rank():
    assert proctree.percentile([], 95) is None
    assert proctree.percentile([5], 95) == 5
    vals = list(range(1, 21))  # 1..20
    assert proctree.percentile(vals, 95) == 19
    assert proctree.percentile(vals, 50) == 10


def test_terminate_tree_kills_stubborn():
    a, b = FakeProc(1, "bolt", 1, 0), FakeProc(2, "stubborn", 1, 0)
    r = proctree.terminate_tree(FakePs([a, b]), [a, b], grace_s=0)
    assert a.terminated and b.terminated and b.killed and not a.killed
    assert r == {"terminated": 2, "killed_after_grace": 1}
