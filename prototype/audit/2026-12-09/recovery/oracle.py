"""Independent oracle: achievable (downtime, loss) pairs for one data role under one scenario.
A strategy is either (1) serve from a member whose data is intact once it is up
(+switchover if it is a standby), or (2) restore a backup onto a member, which can start
only when both the member and the backup are up. Times in minutes. INF = never."""
INF = float("inf")
def strategies(mode, members, backups, switchover, max_lag):
    # members: (name, is_primary, T_up, destroyed); backups: (name, T_up, interval, max_restore)
    out = []
    for name, prim, t, destroyed in members:
        sw = 0 if prim else switchover
        holds = (not destroyed) and (prim or mode != "none")
        if holds:
            loss = 0 if (prim or mode == "sync") else max_lag
            out.append((t + sw, loss, f"serve from {name}"))
        for b, tb, interval, restore in backups:
            out.append((max(t, tb) + restore + sw, interval, f"restore {b} onto {name}"))
    return sorted(out)
def pareto(s):
    return [x for x in s if not any((y[0] <= x[0] and y[1] <= x[1] and y[:2] != x[:2]) for y in s)]
def case(title, tool, *a):
    p = pareto(strategies(*a))
    ok = any(d <= tool[0] and l <= tool[1] for d, l, _ in p)
    print(f"{title}\n  tool pair (recovery {tool[0]}m, loss {tool[1]}m) achievable: {ok}")
    for d, l, how in p: print(f"    achievable: recovery {d}m, loss {l}m  ({how})")
D = 24*60
case("a1 sync, FailPDestroyS (Db1 stops 2h with data; Db2 disk lost, back empty at 5m)", (6, 0),
     "sync", [("Db1", True, 120, False), ("Db2", False, 5, True)], [("Snap", 0, D, 30)], 1, 0)
case("b1 none, FailP (Db1 stops 2h with data; Db2 untouched, holds no data)", (1, 0),
     "none", [("Db1", True, 120, False), ("Db2", False, 0, False)], [("Snap", 0, D, 30)], 1, 0)
case("b3 async 3 members (Db1,Db2 lost, back at 5m; Db3 stops 3h with data, maxLag 5s)", (5, 5/60),
     "async", [("Db1", True, 5, True), ("Db2", False, 5, True), ("Db3", False, 180, False)], [], 1, 5/60)
case("b2 none single (Db1 lost, back at 10m; restore 10m)", (10, 60),
     "none", [("Db1", True, 10, True)], [("Snap", 0, 60, 10)], 0, 0)
