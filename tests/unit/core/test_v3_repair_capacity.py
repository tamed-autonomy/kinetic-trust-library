"""Demonstrated capacity counts durable anchored throughput under backlog."""
import unittest
from fractions import Fraction
from dataclasses import replace
from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3.repair_capacity import RepairCapacityRecord,RepairCapacityWindow,project_repair_capacity


def record(number,at,repairer="root:repairer",hard=True,verified=True):
    return RepairCapacityRecord("sha256:"+format(number,"064x"),repairer,at,hard,verified)


class RepairCapacityTests(unittest.TestCase):
    def test_class_capacity_uses_global_repairer_interval(self):
        from kinetic_trust_library.v3.repair_capacity import project_capacity_by_class
        window=RepairCapacityWindow(0,1,True,(record(1,".1"),record(2,".2")))
        pooled=project_repair_capacity(declared_capacity=4,windows=(window,),repairer_interval=1)
        classes=dict(project_capacity_by_class(pooled,declared_by_class={"first":4,"second":4},
            classes_by_window=({window.records[0].anchor:"first",window.records[1].anchor:"second"},),
            backlog_by_window=({"first":True,"second":True},)))
        self.assertEqual(classes["first"].effective_capacity,1)
        self.assertEqual(classes["second"].effective_capacity,0)
        with self.assertRaises(ValidationError):project_capacity_by_class(pooled,declared_by_class={"first":4,"second":4},
            classes_by_window=({},),backlog_by_window=({"first":True,"second":True},))

    def test_same_instant_records_require_authenticated_order(self):
        soft=record(1,".4",hard=False)
        hard=record(2,".4")
        window=RepairCapacityWindow(0,1,True,(soft,hard))
        with self.assertRaises(ValidationError):
            project_repair_capacity(declared_capacity=4,windows=(window,),repairer_interval=1)
        ordered=replace(window,records=(replace(soft,anchor_order=1),replace(hard,anchor_order=2)))
        self.assertEqual(project_repair_capacity(declared_capacity=4,windows=(ordered,),repairer_interval=1).effective_capacity,2)
        reversed_order=replace(window,records=(replace(soft,anchor_order=2),replace(hard,anchor_order=1)))
        self.assertEqual(project_repair_capacity(declared_capacity=4,windows=(reversed_order,),repairer_interval=1).effective_capacity,1)

    def test_demonstrated_capacity_bounds_declared_rate(self):
        windows=tuple(RepairCapacityWindow(n,n+1,True,(record(2*n+1,n+Fraction(1,10)),record(2*n+2,n+Fraction(1,5)))) for n in range(3))
        value=project_repair_capacity(declared_capacity=4,windows=windows)
        self.assertEqual(value.demonstrated_capacity,2)
        self.assertEqual(value.effective_capacity,2)
        self.assertEqual(value.eligible_record_counts,(2,2,2))

    def test_repairer_interval_does_not_undo_actual_anchoring(self):
        window=RepairCapacityWindow(0,1,True,(record(1,".4"),))
        value=project_repair_capacity(declared_capacity=4,windows=(window,),repairer_interval=1,
            prior_hard_times=(("root:repairer",0),))
        self.assertEqual(value.anchored_record_counts,(1,))
        self.assertEqual(value.eligible_record_counts,(0,))
        self.assertEqual(value.effective_capacity,0)

    def test_unknown_and_zero_capacity_without_demonstrated_history(self):
        self.assertIsNone(project_repair_capacity(declared_capacity=4,windows=()).effective_capacity)
        self.assertIsNone(project_repair_capacity(declared_capacity=None,windows=()).effective_capacity)
        self.assertEqual(project_repair_capacity(declared_capacity=0,windows=()).effective_capacity,0)
        self.assertEqual(project_repair_capacity(declared_capacity=4,windows=(),accountable_roots=0).effective_capacity,0)

    def test_zone_without_backlog_uses_its_declared_capacity(self):
        """Library choice: the RFC does not say what bounds a zone that never had a breach."""
        from kinetic_trust_library.v3.repair_capacity import project_capacity_by_class
        calm=tuple(RepairCapacityWindow(n,n+1,False,()) for n in range(3))
        for declared,effective in ((4,4),(0,0),(None,None)):
            with self.subTest(declared=declared):
                pooled=project_repair_capacity(declared_capacity=declared,windows=calm,open_stock=0)
                self.assertIsNone(pooled.demonstrated_capacity)
                self.assertEqual(pooled.effective_capacity,effective)
                by_class=dict(project_capacity_by_class(pooled,declared_by_class={"only":declared},
                    classes_by_window=({},)*3,backlog_by_window=({"only":False},)*3,open_stock_by_class={"only":0}))["only"]
                self.assertIsNone(by_class.demonstrated_capacity)
                self.assertEqual(by_class.effective_capacity,effective)
        self.assertEqual(project_repair_capacity(declared_capacity=4,windows=calm,open_stock=0,accountable_roots=0).effective_capacity,0)
        failed=calm[:2]+(RepairCapacityWindow(2,3,True,()),)
        self.assertEqual(project_repair_capacity(declared_capacity=4,windows=failed).effective_capacity,0)

    def test_open_or_unstated_stock_leaves_the_capacity_unknown(self):
        """A zone with an open breach has not shown that it can repair one."""
        from kinetic_trust_library.v3.repair_capacity import project_capacity_by_class
        calm=tuple(RepairCapacityWindow(n,n+1,False,()) for n in range(3))
        self.assertIsNone(project_repair_capacity(declared_capacity=4,windows=calm).effective_capacity)
        self.assertIsNone(project_repair_capacity(declared_capacity=4,windows=calm,open_stock=Fraction(1,2)).effective_capacity)
        pooled=project_repair_capacity(declared_capacity=4,windows=calm,open_stock=2)
        self.assertIsNone(pooled.effective_capacity)
        def by_class(**options):
            return {name:value.effective_capacity for name,value in project_capacity_by_class(pooled,
                declared_by_class={"calm":4,"open":4},classes_by_window=({},)*3,
                backlog_by_window=({"calm":False,"open":False},)*3,**options)}
        self.assertEqual(by_class(open_stock_by_class={"calm":0,"open":2}),{"calm":4,"open":None})
        self.assertEqual(by_class(),{"calm":None,"open":None})
        for broken in ({"calm":0},{"calm":0,"open":-1},{"calm":0,"open":True},()):
            with self.subTest(broken=broken),self.assertRaises(ValidationError):by_class(open_stock_by_class=broken)
        # Measured throughput still decides once a window had a backlog.
        measured=calm[:2]+(RepairCapacityWindow(2,3,True,(record(1,"2.4"),)),)
        self.assertEqual(project_repair_capacity(declared_capacity=4,windows=measured,open_stock=2).effective_capacity,1)
        # A calm start needs a complete window to show it, and throughput needs a declaration.
        self.assertIsNone(project_repair_capacity(declared_capacity=4,windows=(),open_stock=0).effective_capacity)
        self.assertIsNone(project_repair_capacity(declared_capacity=None,windows=measured,open_stock=0).effective_capacity)

    def test_a_repair_record_shows_a_backlog_that_the_flag_denies(self):
        """KTP-REPAIR 5.3 counts what was anchored while a breach was open. A repair needs one."""
        from kinetic_trust_library.v3.repair_capacity import project_capacity_by_class
        windows=(RepairCapacityWindow(0,1,False,()),RepairCapacityWindow(1,2,False,(record(1,"1.4"),)))
        pooled=project_repair_capacity(declared_capacity=8,windows=windows,open_stock=0)
        self.assertEqual((pooled.demonstrated_capacity,pooled.effective_capacity),(1,1))
        classes=dict(project_capacity_by_class(pooled,declared_by_class={"calm":8,"repaired":8},
            classes_by_window=({},{windows[1].records[0].anchor:"repaired"}),backlog_by_window=({"calm":False,"repaired":False},)*2,
            open_stock_by_class={"calm":0,"repaired":0}))
        self.assertEqual({name:value.effective_capacity for name,value in classes.items()},{"calm":8,"repaired":1})

    def test_intervals_are_contiguous_and_record_anchors_unique(self):
        first=RepairCapacityWindow(0,1,True,(record(1,".4"),))
        second=RepairCapacityWindow(2,3,True,(record(2,"2.4"),))
        with self.assertRaises(ValidationError):project_repair_capacity(declared_capacity=4,windows=(first,second))
        with self.assertRaises(ValidationError):project_repair_capacity(declared_capacity=4,windows=(replace(first,records=(record(1,".4"),record(1,".5"))),))
        invalid=replace(first,records=(record(1,".4",verified=False),))
        self.assertEqual(project_repair_capacity(declared_capacity=4,windows=(invalid,)).effective_capacity,0)

    def test_only_backlogged_windows_bound_demonstrated_capacity(self):
        windows=(RepairCapacityWindow(0,1,False,()),RepairCapacityWindow(1,2,True,(record(1,"1.4"),)))
        self.assertEqual(project_repair_capacity(declared_capacity=4,windows=windows).demonstrated_capacity,1)
