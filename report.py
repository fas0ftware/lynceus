"""2.7: the weekly report. What changed on the network in the last seven days:

- devices seen for the first time;
- ports that opened (risky ones first) and closed;
- devices that changed habits: online much more or much less than in the week before,
  or online at night (00-05) when they never were in the three weeks before.

Built only from what the scanner already stores (the event log and the hours each device
was seen), so it costs nothing to ask for and needs no root.
"""

from datetime import datetime, timedelta

import advisor
import db

NIGHT = range(0, 6)          # 00:00-05:59
MIN_CHANGE_HOURS = 10        # smaller swings are normal noise (a phone left at home one evening)
RISKY = ("high", "critical")


def _hours(conn, since, until):
    """{mac: set of "YYYY-MM-DDTHH"} in [since, until)."""
    out = {}
    for mac, hour in conn.execute("SELECT mac, hour FROM presence WHERE hour >= ? AND hour < ?",
                                  (since.isoformat(timespec="hours"), until.isoformat(timespec="hours"))):
        out.setdefault(mac, set()).add(hour)
    return out


def week(now=None):
    now = (now or datetime.now()).replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)
    start = now - timedelta(days=7)
    before = start - timedelta(days=7)
    history_start = start - timedelta(days=21)
    with db.get_connection() as conn:
        names = {mac: (name or "", ip or "", vendor or "", bool(trusted)) for mac, name, ip, vendor, trusted in
                 conn.execute("SELECT mac, name, ip, vendor, trusted FROM devices")}
        events = conn.execute("SELECT ts, kind, mac, ip, detail FROM events WHERE ts >= ? ORDER BY id",
                              (start.isoformat(timespec="seconds"),)).fetchall()
        this_week = _hours(conn, start, now)
        last_week = _hours(conn, before, start)
        earlier = _hours(conn, history_start, start)

    def who(mac, ip=""):
        name, last_ip, vendor, trusted = names.get(mac, ("", "", "", False))
        return {"mac": mac, "name": name, "ip": ip or last_ip, "vendor": vendor, "trusted": trusted}

    new_devices, opened, closed = [], [], []
    for ts, kind, mac, ip, detail in events:
        if kind == db.NEW_DEVICE:
            new_devices.append({**who(mac, ip), "ts": ts})
        elif kind in (db.PORT_OPENED, db.PORT_CLOSED):
            port = (detail or "").split("/", 1)[0]
            row = {**who(mac, ip), "ts": ts, "detail": detail or "",
                   "risk": advisor.port_info(int(port))["risk"] if port.isdigit() else "unknown"}
            (opened if kind == db.PORT_OPENED else closed).append(row)
    opened.sort(key=lambda r: (r["risk"] not in RISKY, r["ts"]))

    habits = []
    for mac in sorted(set(this_week) | set(last_week)):
        now_h, then_h = len(this_week.get(mac, ())), len(last_week.get(mac, ()))
        if not then_h or not now_h:
            continue          # new this week, or gone: listed elsewhere (new devices) or simply away
        night = sorted({int(h[11:13]) for h in this_week[mac] if int(h[11:13]) in NIGHT})
        never_at_night = not any(int(h[11:13]) in NIGHT for h in earlier.get(mac, ()))
        reasons = []
        if abs(now_h - then_h) >= MIN_CHANGE_HOURS and (now_h >= 2 * then_h or 2 * now_h <= then_h):
            reasons.append("more" if now_h > then_h else "less")
        if night and never_at_night and earlier.get(mac):
            reasons.append("night")
        if reasons:
            habits.append({**who(mac), "hours": now_h, "hours_before": then_h, "night_hours": night,
                           "reasons": reasons})

    return {
        "from": start.isoformat(timespec="seconds"),
        "to": now.isoformat(timespec="seconds"),
        "new_devices": new_devices,
        "ports_opened": opened,
        "ports_closed": closed,
        "habits": habits,
        "risky_opened": sum(1 for r in opened if r["risk"] in RISKY),
    }


def _label(r):
    return r["name"] or r["ip"] or r["mac"]


def text(rep):
    """The report as plain text (for the terminal, or a notification)."""
    lines = [f"Lynceus weekly report, {rep['from'][:10]} to {rep['to'][:10]}"]
    if not (rep["new_devices"] or rep["ports_opened"] or rep["ports_closed"] or rep["habits"]):
        return "\n".join(lines + ["A quiet week: no new devices, no port changes, no new habits."])
    if rep["new_devices"]:
        lines.append(f"\nNew devices ({len(rep['new_devices'])}):")
        lines += [f"  + {_label(d)}  {d['vendor'] or 'unknown maker'}  first seen {d['ts'][:16]}"
                  for d in rep["new_devices"]]
    if rep["ports_opened"]:
        lines.append(f"\nPorts opened ({len(rep['ports_opened'])}, {rep['risky_opened']} risky):")
        lines += [f"  {'!' if p['risk'] in RISKY else '+'} {_label(p)}  {p['detail']}  ({p['risk']})"
                  for p in rep["ports_opened"]]
    if rep["ports_closed"]:
        lines.append(f"\nPorts closed ({len(rep['ports_closed'])}):")
        lines += [f"  - {_label(p)}  {p['detail']}" for p in rep["ports_closed"]]
    if rep["habits"]:
        lines.append(f"\nChanged habits ({len(rep['habits'])}):")
        for h in rep["habits"]:
            why = []
            if "more" in h["reasons"] or "less" in h["reasons"]:
                why.append(f"online {h['hours']} h this week, {h['hours_before']} h the week before")
            if "night" in h["reasons"]:
                why.append("online at night (" + ", ".join(f"{x:02d}:00" for x in h["night_hours"])
                           + ") for the first time in a month")
            lines.append(f"  ~ {_label(h)}: " + "; ".join(why))
    return "\n".join(lines)
