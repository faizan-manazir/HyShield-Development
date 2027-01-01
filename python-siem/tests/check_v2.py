"""Standalone, network-free checks of the V2 workspace; run from python-siem."""
import json
import re
import os
from pathlib import Path
import sys
import tempfile
import time
import urllib.error
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
TEMP = tempfile.TemporaryDirectory()
os.environ.update(HYSHIELD_DATA=TEMP.name, HYSHIELD_GEO="off", HYSHIELD_CTI="off")
from app import auth, correlation, cti, db, intelligence, local_feeds
from app.main import app
from fastapi.testclient import TestClient


class V2(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.context = TestClient(app)
        cls.client = cls.context.__enter__()
        user = auth.create_user("v2-admin", "Testing-Strong-Password!", "super_admin")
        cls.cookie = auth.make_session(user)
        cls.client.cookies.set(auth.COOKIE_NAME, cls.cookie)
        cls.ip = "8.8.8.8"
        cls.now = datetime.now(timezone.utc).isoformat()
        conn = db.connect()
        for i in range(52):
            ip = cls.ip if i == 0 else f"192.0.2.{i}"
            conn.execute("INSERT INTO sessions(session_id,src_ip,start_time,end_time,event_count,risk_level,summary) VALUES(?,?,?,?,?,?,?)",
                         (f"v2-{i}",ip,cls.now,cls.now,5,"MEDIUM","{}"))
        conn.execute("INSERT INTO geo_cache VALUES (?,?)", (cls.ip, json.dumps({
            "ip":cls.ip,"countryCode":"US","countryName":"United States","flag":"US",
            "city":"Example","lat":40,"lng":-80,"org":"Test","source":"test","asn":64500})))
        events = [
            {"eventid":"cowrie.command.input","input":"wget https://example.org/p?token=secret"},
            {"eventid":"cowrie.login.failed","username":"testing","password":"secret-pass"},
            {"eventid":"cowrie.client.version","version":"SSH-test","src_ip":cls.ip},
        ]
        for i,e in enumerate(events):
            conn.execute("INSERT INTO raw_events VALUES(?,?,?,?,?)",(f"v2-event-{i}","v2-0",cls.now,e["eventid"],json.dumps(e)))
        conn.commit()
        conn.close()

    @classmethod
    def tearDownClass(cls):
        cls.context.__exit__(None,None,None)

    def setUp(self):
        self.client.cookies.set(auth.COOKIE_NAME,self.cookie)

    def test_routes(self):
        for path in ["/dashboard","/countries","/countries?export=1","/actors","/actors?page=2",
                     "/actors?country=US","/actors/8.8.8.8","/actors?export=1","/intelligence",
                     "/analytics?tab=iocs","/analytics?tab=credentials","/analytics?tab=clients",
                     "/analytics?tab=commands","/reports","/sensor-health",
                     "/sessions?source_ip=8.8.8.8","/explorer?source_ip=8.8.8.8","/geomap"]:
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code,200)
        self.assertIn("Page 2 of 2",self.client.get("/actors?page=2").text)
        self.assertIn("8.8.8.8",self.client.get("/actors?country=US").text)
        self.assertNotIn("192.0.2.1</a>",self.client.get("/actors?country=US").text)

    def test_workspace_navigation(self):
        dashboard = self.client.get("/dashboard").text
        nav = re.search(r'<nav id="dashboard-nav"[^>]*>(.*?)</nav>', dashboard, re.S).group(1)
        self.assertEqual(nav.count('class="nav '), 7)
        self.assertIn('href="/geomap"',nav)
        self.assertNotIn('href="/actors"', nav)
        countries = self.client.get("/countries").text
        tabs = re.search(r'<nav class="workspace-tabs"[^>]*>(.*?)</nav>', countries, re.S).group(1)
        self.assertIn('href="/actors"', tabs)
        self.assertIn('href="/analytics?tab=iocs"', tabs)
        self.assertNotIn('href="/sessions"', tabs)
        self.assertNotIn('href="/geomap"', tabs)
        geomap = self.client.get('/geomap').text
        self.assertIn('href="/geomap" aria-current="location"',geomap)
        self.assertNotIn('class="workspace-tabs"',geomap)
        self.assertIn('aria-current="page">Countries', tabs)
        explorer = self.client.get("/explorer").text
        self.assertIn('aria-current="page">Event Explorer', explorer)
        self.assertNotIn('name="source_ip"', explorer)
        self.assertEqual(explorer.count('type="search" name="q"'),1)
        self.assertIn('name="field"', explorer)
        self.assertIn('aria-current="page">Custom Report', self.client.get("/reports/custom").text)

    def test_field_search(self):
        def search(field, q, **extra):
            response = self.client.get("/api/events", params={"field":field,"q":q,**extra})
            self.assertEqual(response.status_code, 200)
            return response.json()
        self.assertEqual(len(search("IP","8.8.8.8")),3)
        self.assertEqual(search("IP","8.8.8"),[])
        self.assertEqual(len(search("ALL","8.8.8.8")),3)
        self.assertEqual(len(search("COMMAND","wget")),1)
        self.assertEqual(search("USERNAME","wget"),[])
        self.assertEqual(len(search("USERNAME","testing")),1)
        self.assertEqual(len(search("SESSION","v2-0")),3)
        self.assertEqual(len(search("EVENT","cowrie.login.failed")),1)
        self.assertEqual(search("COMMAND","wget",category="AUTH"),[])
        page=self.client.get("/explorer?source_ip=8.8.8.8").text
        self.assertIn('value="IP" selected',page)
        self.assertIn('name="q" value="8.8.8.8"',page)
        self.assertNotIn('name="source_ip"',page)
        old=self.client.get("/explorer?q=wget&source_ip=8.8.8.8").text
        self.assertIn('Fixed source: 8.8.8.8',old)
        self.assertIn('name="source_ip" value="8.8.8.8"',old)

    def test_explorer_handles_older_context_and_malformed_mitre(self):
        from app.main import templates
        page = templates.env.get_template("explorer.html").render(
            page="explorer", refresh=0, current_user={"username":"test","role":"super_admin"},
            role_labels={}, events=[], q="", category="ALL", days=0, source_ip="", auto=0,
            page_number=1, has_next=False, filter_query="")
        self.assertIn("All fields",page)
        conn=db.connect()
        old=conn.execute("SELECT summary FROM sessions WHERE session_id='v2-0'").fetchone()[0]
        try:
            conn.execute("UPDATE sessions SET summary=? WHERE session_id='v2-0'",(json.dumps({"mitre":[None,{},{"id":"T1082"}]}),))
            conn.commit()
            self.assertEqual(self.client.get("/explorer").status_code,200)
            self.assertEqual(self.client.get("/api/events").status_code,200)
        finally:
            conn.execute("UPDATE sessions SET summary=? WHERE session_id='v2-0'",(old,))
            conn.commit()
            conn.close()

    def test_ioc_inventory_includes_login_only_sources(self):
        rows=intelligence.ioc_inventory(0, kind="SOURCE")
        self.assertEqual(rows["source_count"],52)
        self.assertTrue(all(i["type"]=="Source IP" and i["unit"]=="sessions" for i in rows["iocs"]))
        query=intelligence.ioc_inventory(0,"8.8.8.8","SOURCE")
        self.assertEqual(len(query["iocs"]),1)
        self.assertEqual(query["iocs"][0]["value"],"8[.]8[.]8[.]8")
        self.assertEqual(query["iocs"][0]["source_ip"],"8.8.8.8")
        page=self.client.get("/analytics?tab=iocs&kind=SOURCE&q=8.8.8.8")
        self.assertEqual(page.status_code,200)
        self.assertIn("Observed source IPs",page.text)
        self.assertIn("8[.]8[.]8[.]8",page.text)
        export=self.client.get("/analytics?tab=iocs&kind=SOURCE&export=1")
        self.assertIn("Count unit",export.text)
        self.assertIn("sessions",export.text)

    def test_ioc_artifact_stream_and_filter(self):
        data=intelligence.ioc_inventory(0,"https://example.org/p","URL")
        self.assertEqual(data["sampled"],1)
        self.assertEqual(len(data["iocs"]),1)
        self.assertEqual(data["iocs"][0]["value"],"hxxps://example[.]org/p")
        self.assertEqual(data["iocs"][0]["unit"],"events")
        self.assertNotIn("secret",str(data))
        # An authentication-only window still has meaningful observed sources.
        conn=db.connect()
        try:
            conn.execute("DELETE FROM raw_events WHERE id='v2-event-0'")
            conn.commit()
            auth_only=intelligence.ioc_inventory(0)
            self.assertEqual(auth_only["sampled"],0)
            self.assertEqual(auth_only["artifact_count"],0)
            self.assertGreater(auth_only["source_count"],0)
            self.assertIn("no command or file events", self.client.get("/analytics?tab=iocs").text)
        finally:
            conn.execute("INSERT INTO raw_events VALUES(?,?,?,?,?)",
                ("v2-event-0","v2-0",self.now,"cowrie.command.input",
                 json.dumps({"eventid":"cowrie.command.input","input":"wget https://example.org/p?token=secret"})))
            conn.commit()
            conn.close()

    def test_watch_roles(self):
        self.assertEqual(self.client.post("/actors/8.8.8.8/watch",data={"watch":"1"},follow_redirects=False).status_code,303)
        all_sources=self.client.get("/actors").text
        watched_sources=self.client.get("/actors?watched=1").text
        self.assertIn('type="checkbox" role="switch" name="watched" value="1"',all_sources)
        self.assertNotIn('name="watched" value="1" checked',all_sources)
        self.assertIn('name="watched" value="1" checked',watched_sources)
        self.assertIn("8.8.8.8",watched_sources)
        self.assertNotIn("192.0.2.1</a>",watched_sources)
        auditor=auth.create_user("v2-auditor","Testing-Strong-Password!","auditor")
        self.client.cookies.set(auth.COOKIE_NAME,auth.make_session(auditor))
        self.assertEqual(self.client.post("/actors/8.8.8.8/watch",data={"watch":"0"}).status_code,403)

    def test_analytics_privacy(self):
        data=intelligence.analytics(7)
        self.assertTrue(any(i["value"]=="hxxps://example[.]org/p" for i in data["iocs"]))
        self.assertNotIn("secret",str(data))
        self.assertTrue(intelligence.csv_text(["x"],[["=1+1"]]).endswith("'=1+1\r\n"))
        self.assertEqual(cti.public_ip("127.0.0.1"),None)
        self.assertEqual(cti.public_ip("192.0.2.1"),None)

    def test_cti_mocked(self):
        with patch.dict(os.environ, {"HYSHIELD_CTI":"on","HYSHIELD_ABUSEIPDB_KEY":"test-key","HYSHIELD_ABUSEIPDB_DAILY_LIMIT":"1"}):
            with patch.object(cti,"_json",return_value={"data":{"abuseConfidenceScore":91,"totalReports":3}}) as mocked:
                self.assertEqual(cti.fetch("abuseipdb",self.ip)["score"],91)
                self.assertEqual(mocked.call_args.args[1],"Key")
                self.assertTrue(cti._attempt("abuseipdb",self.ip))
                self.assertFalse(cti._attempt("abuseipdb",self.ip))
        profile,_=cti.profiles(self.ip)
        self.assertEqual(cti.reputation(profile[self.ip]),91)
        self.assertEqual(len(cti.history(self.ip)),1)

    def test_cti_progress_and_auth_pause(self):
        # Use a different provider from the existing AbuseIPDB quota regression test.
        with patch.dict(os.environ, {"HYSHIELD_CTI":"on","HYSHIELD_OTX_KEY":"test-key"}):
            now = int(time.time())
            failure = urllib.error.HTTPError("https://example.invalid", 401, "Unauthorized", {}, None)
            with patch.object(cti,"fetch",side_effect=failure) as mocked:
                self.assertTrue(cti._attempt("otx",self.ip,now))
                self.assertFalse(cti._attempt("otx",self.ip,now+5))
                self.assertEqual(mocked.call_count,1)
            state=next(p for p in cti.provider_status(include_progress=True) if p["id"]=="otx")
            self.assertEqual((state["total"],state["failed"],state["pending"]), (1,1,0))
            self.assertEqual(state["pause"], "Authentication failed")
            profile,_=cti.profiles(self.ip)
            self.assertEqual(cti.status_label("otx",self.ip,profile[self.ip]),"Authentication failed")
            self.assertEqual(cti.status_label("otx","192.0.2.1",{}),"Not public")
            self.assertEqual(cti.status_label("otx","1.1.1.1",{}),"Pending")
            page=self.client.get("/intelligence").text
            self.assertIn("0/1 public IPs enriched",page)
            self.assertIn("<strong>1</strong> failed",page)
            self.assertIn('class="cti-progress-bar" value="0" max="1"',page)
            # The authentication pause must expire; a new attempt succeeds with a valid key.
            with patch.object(cti,"fetch",return_value={"pulses":0}):
                self.assertTrue(cti._attempt("otx",self.ip,now+cti.AUTH_RETRY+1))
            state=next(p for p in cti.provider_status(include_progress=True) if p["id"]=="otx")
            self.assertEqual((state["enriched"],state["failed"]),(1,0))

    def test_cti_older_provider_context(self):
        from app.main import templates
        page=templates.env.get_template("intelligence.html").render(
            page="intelligence", refresh=0, current_user={"username":"test","role":"super_admin"},
            role_labels={}, sources=[], providers=[{"id":"abuseipdb","name":"AbuseIPDB",
                           "enabled":True,"used":27,"limit":200}])
        self.assertIn("Enrichment progress is unavailable",page)
        self.assertNotIn("<progress",page)
        self.assertNotIn("/ public IPs enriched",page)

    def test_cti_pacing(self):
        worker=cti.Worker()
        clock=[0]
        calls=[]
        def wait(seconds):
            clock[0] += seconds
            if clock[0] >= 16:
                worker.stop()
        def attempt(provider,ip,now):
            calls.append(clock[0])
            return True
        with patch.object(cti.time,"monotonic",side_effect=lambda: clock[0]), \
             patch.object(cti,"enabled",side_effect=lambda p: p=="abuseipdb"), \
             patch.object(cti,"_candidates",return_value=[self.ip]), \
             patch.object(cti,"_attempt",side_effect=attempt), \
             patch.object(worker.stopped,"wait",side_effect=wait):
            worker.run()
        self.assertEqual(calls,[0,5,10,15])

    def test_probe_heuristic(self):
        events=[{"eventid":"cowrie.command.input","input":v} for v in ("uname","whoami","uptime")]
        self.assertTrue(correlation.evaluate_session(events)["summary"]["possibleFingerprinting"])
        self.assertFalse(correlation.evaluate_session(events[:1])["summary"]["possibleFingerprinting"])

    def test_offline_feed(self):
        f=Path(TEMP.name)/"drop.jsonl"
        f.write_text('{"cidr":"8.8.8.0/24"}\n')
        with patch.dict(os.environ,{"HYSHIELD_SPAMHAUS_DROP_FILE":str(f)}):
            self.assertEqual(local_feeds.drop_match(self.ip),"8.8.8.0/24")
            self.assertEqual(local_feeds.drop_match("1.1.1.1"),"")


if __name__=="__main__":
    unittest.main(verbosity=2)
