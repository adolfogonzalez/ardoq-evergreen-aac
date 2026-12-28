"""Which record is the one component of a real thing (ADR 0086)."""

import unittest
from datetime import datetime, timedelta, timezone
from typing import List, Optional, Sequence, Tuple

from ardoq_sync.sync.fold_plan import (
    MAX_RUNS_WAITING,
    FoldPlan,
    FoldState,
    Home,
    RecordKey,
    RunRecords,
    SettledRecord,
    plan_folds,
)

NOW = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
ORDER = ("Azure", "Ansible", "ServiceNow")
VM: RecordKey = ("Azure", "vm-1")
HOST: RecordKey = ("Ansible", "host-1")
ITEM: RecordKey = ("ServiceNow", "ci-1")
ALL = (VM, HOST, ITEM)


def settled(*groups: Tuple[str, Sequence[RecordKey]]) -> List[SettledRecord]:
    return [SettledRecord(key, entity) for entity, keys in groups for key in keys]


def read(
    *keys: RecordKey,
    unread: Sequence[str] = (),
    in_ardoq: Sequence[RecordKey] = ALL,
    now: datetime = NOW,
    holders: Sequence[RecordKey] = (),
    unrecorded: Sequence[str] = (),
) -> RunRecords:
    return RunRecords(
        ORDER,
        {key: f"{key[0]} machine" for key in keys},
        set(ORDER) - set(unread),
        set(in_ardoq),
        now,
        set(holders),
        set(unrecorded),
    )


ONE_THING = settled(("ENT-1", ALL))


class TestTheHome(unittest.TestCase):
    def first(self) -> FoldPlan:
        return plan_folds(ONE_THING, read(*ALL), FoldState())

    def test_one_component_stands_for_three_records(self) -> None:
        plan = self.first()
        self.assertEqual({HOST: VM, ITEM: VM}, plan.folded)
        self.assertEqual({"ENT-1": Home(VM)}, plan.state.homes)
        self.assertEqual({}, plan.waiting)

    def test_a_thing_one_source_knows_is_pushed_and_not_kept_in_the_state(self) -> None:
        plan = plan_folds(settled(("ENT-1", [ITEM])), read(ITEM), FoldState())
        self.assertEqual(FoldState(), plan.state)

    def test_the_source_that_discovers_a_thing_takes_the_home_when_it_comes(self) -> None:
        before = FoldState(homes={"ENT-1": Home(ITEM)}, folded={HOST: ITEM})
        plan = plan_folds(ONE_THING, read(*ALL, in_ardoq=[HOST, ITEM]), before)
        # It gets its component first, and takes over once that is there.
        self.assertEqual({HOST: ITEM}, plan.folded)
        self.assertEqual((VM,), plan.apart)
        self.assertEqual({}, plan.moved)
        self.assertEqual(before.homes, plan.state.homes)
        then = plan_folds(ONE_THING, read(*ALL), plan.state)
        self.assertEqual({HOST: VM, ITEM: VM}, then.folded)
        self.assertEqual({"ENT-1": (ITEM, VM)}, then.moved)

    def test_a_home_without_a_component_gives_way_at_once(self) -> None:
        before = FoldState(homes={"ENT-1": Home(HOST)}, folded={ITEM: HOST})
        plan = plan_folds(ONE_THING, read(*ALL, in_ardoq=[]), before)
        self.assertEqual({HOST: VM, ITEM: VM}, plan.folded)
        self.assertEqual({"ENT-1": (HOST, VM)}, plan.moved)

    def test_new_records_of_a_new_thing_are_folded_at_once(self) -> None:
        plan = plan_folds(ONE_THING, read(*ALL, in_ardoq=[]), FoldState())
        self.assertEqual({HOST: VM, ITEM: VM}, plan.folded)

    def test_nothing_is_folded_into_a_component_that_is_not_there(self) -> None:
        unread = read(HOST, ITEM, unread=["Azure"], in_ardoq=[HOST, ITEM])
        self.assertEqual({ITEM: HOST}, plan_folds(ONE_THING, unread, FoldState()).folded)
        held = read(HOST, ITEM, unread=["Azure"])
        self.assertEqual({HOST: VM, ITEM: VM}, plan_folds(ONE_THING, held, FoldState()).folded)

    def test_a_home_whose_push_failed_leaves_its_records_to_be_pushed(self) -> None:
        first = plan_folds(ONE_THING, read(*ALL, in_ardoq=[]), FoldState())
        self.assertEqual({HOST: VM, ITEM: VM}, first.folded)
        for settled_now in (ONE_THING, None):
            with self.subTest(model=settled_now is not None):
                plan = plan_folds(settled_now, read(*ALL, in_ardoq=[]), first.state)
                self.assertEqual({}, plan.folded)
        # One of them has a component now: the other can stand behind the home again.
        plan = plan_folds(ONE_THING, read(*ALL, in_ardoq=[ITEM]), first.state)
        self.assertEqual(({HOST: VM}, (ITEM,)), (plan.folded, plan.apart))

    def test_a_record_that_holds_others_is_not_folded(self) -> None:
        plan = plan_folds(ONE_THING, read(*ALL, holders=[HOST]), FoldState())
        self.assertEqual({ITEM: VM}, plan.folded)
        self.assertEqual((HOST,), plan.apart)
        without = plan_folds(None, read(*ALL, holders=[ITEM]), plan.state)
        self.assertEqual({}, without.folded)

    def test_a_home_may_hold_others(self) -> None:
        plan = plan_folds(ONE_THING, read(*ALL, holders=[VM]), FoldState())
        self.assertEqual({HOST: VM, ITEM: VM}, plan.folded)
        self.assertEqual((), plan.apart)

    def test_a_source_outside_the_order_is_never_folded(self) -> None:
        design: RecordKey = ("ArchitectureAsCode", "node-1")
        plan = plan_folds(settled(("ENT-1", [VM, design])), read(VM, design), FoldState())
        self.assertEqual({}, plan.folded)

    def test_of_two_records_of_one_source_the_one_with_a_component_is_the_home(self) -> None:
        older: RecordKey = ("Azure", "vm-0")
        two = settled(("ENT-1", [older, VM]))
        plan = plan_folds(two, read(older, VM, in_ardoq=[VM]), FoldState())
        self.assertEqual({older: VM}, plan.folded)
        # And it stays the home when the other has one too.
        both = read(older, VM, in_ardoq=[older, VM])
        then = plan_folds(two, both, plan.state)
        self.assertEqual(({older: VM}, {}), (then.folded, then.moved))
        self.assertEqual({VM: older}, plan_folds(two, both, FoldState()).folded)

    def test_a_home_nothing_says_was_pushed_takes_in_only_what_has_no_component(self) -> None:
        run = read(*ALL, in_ardoq=[VM, ITEM], unrecorded=["Azure"])
        plan = plan_folds(ONE_THING, run, FoldState())
        self.assertEqual(({HOST: VM}, (ITEM,)), (plan.folded, plan.apart))
        # What stood behind it goes on doing so.
        before = FoldState({"ENT-1": Home(VM)}, {ITEM: VM})
        self.assertEqual({HOST: VM, ITEM: VM}, plan_folds(ONE_THING, run, before).folded)

    def test_a_home_with_nothing_behind_it_is_remembered(self) -> None:
        before = plan_folds(ONE_THING, read(*ALL), FoldState()).state
        alone = plan_folds(settled(("ENT-1", [VM])), read(VM), before)
        self.assertEqual({"ENT-1": Home(VM)}, alone.state.homes)

    def test_equal_input_in_another_order_gives_an_equal_plan(self) -> None:
        self.assertEqual(self.first(), plan_folds(ONE_THING[::-1], read(*ALL[::-1]), FoldState()))


class TestAHomeThatIsGone(unittest.TestCase):
    def setUp(self) -> None:
        self.before = plan_folds(ONE_THING, read(*ALL), FoldState()).state
        self.rest = settled(("ENT-1", [HOST, ITEM]))

    def after(self, days: int, model: Optional[List[SettledRecord]]) -> FoldPlan:
        gone = plan_folds(model, read(HOST, ITEM), self.before)
        self.assertEqual({HOST: VM, ITEM: VM}, gone.folded)
        return plan_folds(model, read(HOST, ITEM, now=NOW + timedelta(days=days)), gone.state)

    def test_it_keeps_its_place_for_the_days_of_grace(self) -> None:
        plan = self.after(6, self.rest)
        self.assertEqual({HOST: VM, ITEM: VM}, plan.folded)
        self.assertEqual({}, plan.moved)

    def test_the_next_source_has_the_home_after_them(self) -> None:
        plan = self.after(7, self.rest)
        self.assertEqual({ITEM: HOST}, plan.folded)
        self.assertEqual({"ENT-1": (VM, HOST)}, plan.moved)

    def test_one_that_returns_starts_the_days_again(self) -> None:
        gone = plan_folds(self.rest, read(HOST, ITEM), self.before)
        back = plan_folds(ONE_THING, read(*ALL, now=NOW + timedelta(days=6)), gone.state)
        self.assertEqual({"ENT-1": Home(VM)}, back.state.homes)

    def test_another_record_of_its_source_takes_its_place_at_once(self) -> None:
        # A machine that replaced it; one of another source waits for the days.
        new: RecordKey = ("Azure", "vm-9")
        plan = plan_folds(
            settled(("ENT-1", [new, HOST, ITEM])), read(new, HOST, ITEM, in_ardoq=[]), self.before
        )
        self.assertEqual({HOST: new, ITEM: new}, plan.folded)
        self.assertEqual({"ENT-1": (VM, new)}, plan.moved)
        # Where its source was not read whole, it may be there still.
        unread = read(new, HOST, ITEM, unread=["Azure"], in_ardoq=[VM])
        kept = plan_folds(settled(("ENT-1", [new, HOST, ITEM])), unread, self.before)
        self.assertEqual({new: VM, HOST: VM, ITEM: VM}, kept.folded)

    def test_a_source_that_was_not_read_says_nothing_is_gone(self) -> None:
        plan = plan_folds(
            self.rest,
            read(HOST, ITEM, unread=["Azure"], now=NOW + timedelta(days=30)),
            self.before,
        )
        self.assertEqual({HOST: VM, ITEM: VM}, plan.folded)
        self.assertIsNone(plan.state.homes["ENT-1"].missing_since)

    def test_without_the_model_too_nothing_stands_behind_what_is_deleted(self) -> None:
        self.assertEqual({HOST: VM, ITEM: VM}, self.after(6, None).folded)
        plan = self.after(7, None)
        self.assertEqual({}, plan.folded)
        self.assertEqual({}, plan.waiting)

    def test_a_record_whose_home_went_without_the_model_does_not_wait(self) -> None:
        gone = plan_folds(None, read(HOST, ITEM), self.before)
        later = read(HOST, ITEM, in_ardoq=[], now=NOW + timedelta(days=7))
        plan = plan_folds(None, later, gone.state)
        self.assertEqual(({}, {}), (plan.folded, plan.waiting))


class TestADoubtMergesNothing(unittest.TestCase):
    def test_nothing_is_newly_folded_without_the_model(self) -> None:
        plan = plan_folds(None, read(*ALL), FoldState())
        self.assertEqual({}, plan.folded)
        self.assertEqual({}, plan.waiting)

    def test_what_was_folded_stays_so_without_the_model(self) -> None:
        before = plan_folds(ONE_THING, read(*ALL), FoldState()).state
        self.assertEqual(before, plan_folds(None, read(*ALL), before).state)

    def test_a_home_nothing_says_was_pushed_keeps_what_stood_behind_it(self) -> None:
        before = plan_folds(ONE_THING, read(*ALL), FoldState()).state
        for settled_now in (ONE_THING, None):
            run = read(*ALL, in_ardoq=[], unrecorded=["Azure"])
            with self.subTest(model=settled_now is not None):
                self.assertEqual(before.folded, plan_folds(settled_now, run, before).folded)

    def test_a_folded_record_its_source_no_longer_holds_stands_behind_nothing(self) -> None:
        before = plan_folds(ONE_THING, read(*ALL), FoldState()).state
        self.assertEqual({ITEM: VM}, plan_folds(None, read(VM, ITEM), before).folded)
        unread = read(VM, ITEM, unread=["Ansible"])
        self.assertEqual({HOST: VM, ITEM: VM}, plan_folds(None, unread, before).folded)

    def test_a_record_that_lost_its_home_without_the_model_is_pushed_at_once(self) -> None:
        # Another of its kind is still folded, for which a new one would wait.
        other: RecordKey = ("Azure", "vm-2")
        item: RecordKey = ("ServiceNow", "ci-2")
        before = FoldState(
            {"ENT-1": Home(VM, NOW - timedelta(days=7)), "ENT-2": Home(other)},
            {ITEM: VM, item: other},
        )
        plan = plan_folds(None, read(other, ITEM, item, in_ardoq=[other]), before)
        self.assertEqual(({item: other}, {}), (plan.folded, plan.waiting))

    def test_a_new_record_of_a_kind_that_is_folded_waits_and_is_then_pushed(self) -> None:
        new: RecordKey = ("ServiceNow", "ci-2")
        run = read(*ALL, new)
        first = plan_folds(ONE_THING, read(*ALL), FoldState()).state
        for model in (None, ONE_THING):
            with self.subTest(model=model is not None):
                state = first
                for runs in range(1, MAX_RUNS_WAITING + 1):
                    plan = plan_folds(model, run, state)
                    self.assertEqual({new: runs}, plan.waiting)
                    self.assertEqual((), plan.overdue)
                    state = plan.state
                plan = plan_folds(model, run, state)
                self.assertEqual({}, plan.waiting)
                self.assertEqual((new,), plan.overdue)

    def test_no_other_record_waits(self) -> None:
        new: RecordKey = ("ServiceNow", "ci-2")
        for case, run in {
            "it has a component": read(*ALL, new, in_ardoq=[*ALL, new]),
            "it holds others": read(*ALL, new, holders=[new]),
            "nothing of its source is folded": read(VM, HOST, new),
        }.items():
            with self.subTest(case=case):
                self.assertEqual({}, plan_folds(ONE_THING, run, FoldState()).waiting)
        other_kind = read(*ALL, new)
        kinds = {**other_kind.kinds, new: "Location"}
        run = RunRecords(ORDER, kinds, set(ORDER), set(ALL), NOW)
        self.assertEqual({}, plan_folds(ONE_THING, run, FoldState()).waiting)


class TestAMatchThatChanges(unittest.TestCase):
    def test_a_record_that_is_separated_has_its_own_component(self) -> None:
        before = plan_folds(ONE_THING, read(*ALL), FoldState()).state
        plan = plan_folds(settled(("ENT-1", [VM, ITEM]), ("ENT-2", [HOST])), read(*ALL), before)
        self.assertEqual({ITEM: VM}, plan.folded)

    def test_a_home_that_is_separated_leaves_at_once(self) -> None:
        before = plan_folds(ONE_THING, read(*ALL), FoldState()).state
        plan = plan_folds(settled(("ENT-1", [HOST, ITEM]), ("ENT-2", [VM])), read(*ALL), before)
        self.assertEqual({ITEM: HOST}, plan.folded)
        self.assertEqual({"ENT-1": (VM, HOST)}, plan.moved)

    def test_a_home_that_is_separated_leaves_though_the_next_has_no_component(self) -> None:
        before = FoldState(homes={"ENT-1": Home(HOST)}, folded={ITEM: HOST})
        apart = settled(("ENT-1", [VM, ITEM]), ("ENT-2", [HOST]))
        plan = plan_folds(apart, read(*ALL, in_ardoq=[HOST]), before)
        self.assertEqual({ITEM: VM}, plan.folded)
        self.assertEqual({"ENT-1": (HOST, VM)}, plan.moved)

    def test_a_folded_record_the_model_says_nothing_of_any_more_does_not_wait(self) -> None:
        # Another of its kind is still folded, for which a new one would wait.
        other: RecordKey = ("Azure", "vm-2")
        item: RecordKey = ("ServiceNow", "ci-2")
        before = FoldState({"ENT-1": Home(VM), "ENT-2": Home(other)}, {ITEM: VM, item: other})
        rest = settled(("ENT-1", [VM]), ("ENT-2", [other, item]))
        plan = plan_folds(rest, read(VM, other, ITEM, item, in_ardoq=[VM, other]), before)
        self.assertEqual(({item: other}, {}), (plan.folded, plan.waiting))

    def test_two_entities_that_become_one_have_one_home(self) -> None:
        before = plan_folds(
            settled(("ENT-1", [HOST, ITEM]), ("ENT-2", [VM])), read(*ALL), FoldState()
        ).state
        self.assertEqual({ITEM: HOST}, before.folded)
        plan = plan_folds(ONE_THING, read(*ALL), before)
        self.assertEqual({HOST: VM, ITEM: VM}, plan.folded)
        self.assertEqual({"ENT-1": (HOST, VM)}, plan.moved)


if __name__ == "__main__":
    unittest.main()
