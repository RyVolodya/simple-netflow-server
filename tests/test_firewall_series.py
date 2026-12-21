import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"backend"))
from app.firewall_series import chart_window, chart_step, fill_series, MAX_BUCKETS, EVENT_TYPES

class FirewallChartTests(unittest.TestCase):
    def setUp(self):
        self.now=datetime(2026,12,21,20,45,38,tzinfo=timezone.utc)

    def test_preset_hour_exact_and_empty(self):
        start,end=chart_window(self.now,1)
        self.assertEqual(end-start,timedelta(hours=1))
        self.assertEqual(end,self.now)
        self.assertEqual(chart_step(start,end,30),5)
        series,totals,types=fill_series(start,end,5,[])
        self.assertEqual(totals,{})
        self.assertEqual(types,list(EVENT_TYPES))
        self.assertTrue(all(v is None for v in series[0]["events"].values()))
        self.assertTrue(all(v==0 for point in series[1:] for v in point["events"].values()))
        self.assertEqual(len(series),13)
        self.assertEqual(series[0]["bucket"],start)
        self.assertEqual(series[-1]["bucket"],end)
        self.assertTrue(all(x["n"]==0 and x["blocked"]==0 for x in series[1:]))

    def test_all_presets(self):
        for hours in (1,6,12,24,168,720):
            start,end=chart_window(self.now,hours)
            step=chart_step(start,end,10)
            self.assertEqual(step,5 if hours<=24 else 10)
            points,_,_=fill_series(start,end,step,[])
            self.assertEqual(points[0]["bucket"],start)
            self.assertEqual(points[-1]["bucket"],end)
            self.assertEqual(end-start,timedelta(hours=hours))

    def test_custom_boundaries_and_partial_bucket(self):
        start=self.now-timedelta(minutes=17,seconds=12)
        end=self.now-timedelta(minutes=3)
        a,b=chart_window(self.now,date_from=start,date_to=end)
        self.assertEqual((a,b),(start,end))
        rows=[{"bucket":start,"action":"Denied","n":1},{"bucket":start,"action":"Flow created","n":2},{"bucket":start+timedelta(minutes=10),"action":"Dropped","n":4},{"bucket":start+timedelta(minutes=10),"action":"Alert","n":3}]
        points,totals,_=fill_series(a,b,5,rows)
        self.assertEqual(totals,{"Denied":1,"Flow created":2,"Dropped":4,"Alert":3})
        self.assertEqual([x["n"] for x in points],[None,3,0,7])
        self.assertEqual([x["blocked"] for x in points],[None,1,0,4])
        self.assertEqual(points[-1]["bucket"],end)

    def test_from_only_and_to_only(self):
        start=self.now-timedelta(hours=3)
        self.assertEqual(chart_window(self.now,date_from=start),(start,self.now))
        to=self.now-timedelta(hours=1)
        self.assertEqual(chart_window(self.now,date_to=to,oldest=start),(start,to))
        self.assertEqual(chart_window(self.now,date_to=to),(to-timedelta(hours=24),to))
        self.assertEqual(chart_window(self.now,date_to=to,oldest=self.now),(to-timedelta(hours=24),to))

    def test_utc_and_validation(self):
        local=self.now.astimezone(timezone(timedelta(hours=2)))-timedelta(hours=1)
        self.assertEqual(chart_window(self.now,date_from=local)[0],self.now-timedelta(hours=1))
        with self.assertRaises(ValueError):
            chart_window(self.now,date_from=self.now,date_to=self.now)
        self.assertEqual(chart_window(self.now,date_to=self.now+timedelta(days=1))[1],self.now)

    def test_long_range_cap(self):
        start,end=chart_window(self.now,date_from=self.now-timedelta(days=3650))
        step=chart_step(start,end,5)
        self.assertEqual(step%5,0)
        self.assertLessEqual(len(fill_series(start,end,step,[])[0]),MAX_BUCKETS+1)

    def test_all_event_types_distinct_lines(self):
        start,end=chart_window(self.now,1)
        rows=[{"bucket":start,"action":action,"n":i+1} for i,action in enumerate(EVENT_TYPES)]
        rows.append({"bucket":start+timedelta(minutes=5),"action":"Flow created","n":10})
        rows.append({"bucket":start+timedelta(minutes=10),"action":"Future event","n":4})
        points,totals,types=fill_series(start,end,5,rows)
        self.assertEqual(types,[*EVENT_TYPES,"Future event"])
        self.assertEqual(points[1]["events"]["Alert"],4)
        self.assertEqual(points[1]["blocked"],3+7)
        self.assertEqual(points[2]["events"]["Flow created"],10)
        self.assertEqual(points[3]["events"]["Future event"],4)
        self.assertEqual(points[4]["events"]["Future event"],0)
        self.assertEqual(sum(p["n"] or 0 for p in points),sum(totals.values()))
        for action in types:
            self.assertEqual(sum(p["events"][action] or 0 for p in points),totals.get(action,0))

if __name__=="__main__":
    unittest.main()
