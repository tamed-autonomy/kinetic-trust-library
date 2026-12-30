import unittest
from kinetic_trust_library.v3.repair_recovery import RecoveryWindow, project_recovery
from kinetic_trust_library.errors import ValidationError


class RepairRecoveryTests(unittest.TestCase):
    def project(self, windows, previous="debt-growth", **kw):
        return project_recovery(previous_tier=previous, windows=windows,
            criticality=2, recovery_windows=3, recovery_margin="0.1",
            stock_target=1, amendment_rate_limit="0.1",
            nonattendance_rate_limit="0.1", **kw)

    def test_br33_requires_the_whole_recovery_predicate(self):
        first=RecoveryWindow("0.95",3,"1.2","0.1",0)
        good=RecoveryWindow("0.85",1,0,0,0)
        self.assertEqual(self.project((first,)).tier,"debt-growth")
        result=self.project((first,good,good,good))
        self.assertEqual(result.tier,"reserve-gone")
        self.assertTrue(result.recovered)
        self.assertTrue(result.rule_repair_required)
        for bad in (RecoveryWindow("0.9",1,0,0,0), RecoveryWindow("0.85",2,0,0,0),
                    RecoveryWindow("0.85",1,1,0,0), RecoveryWindow("0.85",1,0,"0.1",0),
                    RecoveryWindow("0.85",1,0,0,"0.1"),
                    RecoveryWindow(None,1,0,0,0)):
            self.assertEqual(self.project((good,bad,good)).tier,"debt-growth")

    def test_crisis_needs_sustained_measure_and_never_authorizes_emergency(self):
        high=RecoveryWindow(2,5,1,0,0)
        self.assertEqual(self.project((high,high),previous="normal").tier,"debt-growth")
        result=self.project((high,high,high),previous="normal",crisis_invariants_preserved=False)
        self.assertEqual(result.tier,"crisis")
        self.assertTrue(result.consequential_hosting_forbidden)
        self.assertTrue(result.rule_repair_required)
        self.assertFalse(result.emergency_authorized)
        quiet=RecoveryWindow("0.1",0,0,0,0)
        self.assertTrue(self.project((quiet,),previous="normal",
            crisis_invariants_preserved=False).consequential_hosting_forbidden)

    def test_quiet_or_unknown_does_not_discharge_a_prior_crisis(self):
        good=RecoveryWindow("0.39",0,0,0,0)
        self.assertEqual(self.project((good,),previous="crisis").tier,"crisis")
        self.assertEqual(self.project((good,good,good),previous="crisis").tier,"normal")
        unknown=RecoveryWindow(None,0,None,0,0)
        result=self.project((unknown,),previous="normal")
        self.assertFalse(result.measurement_complete)
        self.assertEqual(result.tier,"normal")

    def test_who_leaves_a_tier_enters_the_highest_one_that_would_not_end(self):
        """Otherwise a worse tier would be easier to leave than a milder one."""
        for value,after in (("0.39",("normal","normal","normal")),("0.4",("reserve-gone",)*3),("0.45",("reserve-gone",)*3),
                            ("0.89",("reserve-gone",)*3),("0.9",("reserve-gone","debt-growth","debt-growth")),("1",("reserve-gone","debt-growth","debt-growth"))):
            row=RecoveryWindow(value,0,0,0,0)
            for previous,tier in zip(("reserve-gone","debt-growth","crisis"),after):
                with self.subTest(value=value,previous=previous):
                    result=self.project((row,)*3,previous=previous)
                    self.assertEqual((result.tier,result.recovered),(tier,tier!=previous))
        # The worst moment of a window counts for each of them.
        worst=RecoveryWindow("0.1",0,0,0,0,highest_utilization="0.45")
        self.assertEqual(self.project((worst,)*3,previous="crisis").tier,"reserve-gone")
        low=RecoveryWindow("0.1",0,0,0,0)
        self.assertEqual(self.project((worst,low,low),previous="crisis").tier,"reserve-gone")
        # Without a tier there is none that ends.
        calm=self.project((low,)*3,previous="normal")
        self.assertEqual((calm.tier,calm.recovered),("normal",False))

    def test_a_window_that_runs_neither_ends_a_tier_nor_keeps_one(self):
        """Otherwise a tier that has ended would come back, or one would end that the next window still has."""
        good=RecoveryWindow("0.1",0,0,0,0);whole=(good,)*3
        self.assertEqual(self.project(whole,running=good).tier,"normal")
        self.assertFalse(self.project((good,)*2,running=good).recovered)
        self.assertFalse(self.project((RecoveryWindow("0.1",2,0,0,0),good,good),running=good).recovered)
        for bad,tier in ((RecoveryWindow("0.9",0,0,0,0),"reserve-gone"),(RecoveryWindow("0.1",2,0,0,0),"normal"),
                         (RecoveryWindow("0.1",0,1,0,0),"normal"),(RecoveryWindow("0.1",0,0,"0.1",0),"normal"),
                         (RecoveryWindow("0.1",0,0,0,"0.1"),"normal"),(RecoveryWindow(None,0,0,0,0),"normal")):
            with self.subTest(bad):
                result=self.project(whole,running=bad)
                self.assertEqual((result.tier,result.recovered),(tier,True))
                self.assertEqual(result.measurement_complete,bad.conservative_utilization is not None)
                self.assertEqual(self.project((*whole,bad)).tier,"debt-growth")
        with self.assertRaises(ValidationError):self.project(whole,running=object())

    def test_a_window_that_runs_can_begin_a_tier_and_makes_no_crisis(self):
        unknown,calm,high=(RecoveryWindow(value,0,0,0,0) for value in (None,"0.1",2))
        self.assertEqual(self.project((calm,),previous="normal",running=high).tier,"debt-growth")
        self.assertEqual(self.project((unknown,),previous="normal",running=high).tier,"debt-growth")
        self.assertEqual(self.project((high,),previous="normal",running=unknown).tier,"debt-growth")
        self.assertEqual(self.project((high,),previous="normal",running=calm).tier,"debt-growth")
        self.assertEqual(self.project((high,high),previous="normal",running=high).tier,"debt-growth")
        self.assertEqual(self.project((calm,high,high),previous="normal",running=high).tier,"debt-growth")
        self.assertEqual(self.project((high,)*3,previous="normal",running=calm).tier,"crisis")

    def test_what_was_measured_before_a_window_ended_counts(self):
        """It begins a tier and it keeps one. A crisis has to be held."""
        calm=RecoveryWindow("0.1",0,0,0,0)
        for value,tier in (("0.5","normal"),("0.6","reserve-gone"),("1.5","debt-growth"),("2.5","debt-growth")):
            for known in ("0.1",None):
                row=RecoveryWindow(known,0,0,0,0,highest_utilization=value)
                with self.subTest(value=value,known=known):
                    self.assertEqual(self.project((calm,calm,row),previous="normal").tier,tier)
                    self.assertEqual(self.project((calm,),previous="normal",running=row).tier,tier)
                    self.assertEqual(self.project((row,)*3,previous="normal").tier,tier)
        for value,recovered in (("0.89",True),("0.9",False),("1.5",False)):
            for name in ("highest_utilization","held_utilization"):
                row=RecoveryWindow("0.1",0,0,0,0,**{name:value})
                with self.subTest(value=value,name=name):
                    self.assertIs(self.project((calm,row,calm)).recovered,recovered)
                    self.assertIs(self.project((calm,)*3,running=row).recovered,True)
        for value in (-1,None):
            for name in ("highest_utilization","held_utilization"):
                with self.subTest(value=value,name=name),self.assertRaises(ValidationError):
                    self.project((RecoveryWindow("0.1",0,0,0,0,**{name:value}),))

    def test_what_a_window_had_at_least_when_it_ended_makes_a_crisis(self):
        """Also if the exact value is unknown, for example because of one class."""
        for held,tier in ((2,"crisis"),("1.99","debt-growth"),("0.6","reserve-gone"),("0.5","normal")):
            row=RecoveryWindow(None,0,None,0,0,held_utilization=held)
            with self.subTest(held=held):
                self.assertEqual(self.project((row,)*3,previous="normal").tier,tier)
                self.assertEqual(self.project((RecoveryWindow(2,0,0,0,0),row,row),previous="normal").tier,tier)
                self.assertNotEqual(self.project((row,)*2,previous="normal",running=row).tier,"crisis")

    def test_malformed_evidence_is_rejected(self):
        for windows in ((), [], (object(),), (RecoveryWindow(True,0,0,0,0),),
                        (RecoveryWindow(0,-1,0,0,0),)):
            with self.assertRaises(ValidationError):
                self.project(windows)


if __name__ == "__main__":
    unittest.main()
