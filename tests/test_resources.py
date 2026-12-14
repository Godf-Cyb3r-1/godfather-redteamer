import unittest
from unittest.mock import patch

from redloop.exec.resources import SystemHealth, SystemSnapshot


def snapshot(
    *,
    cpu_count=8,
    load1=0.8,
    memory_available_mb=4096.0,
    disk_free_mb=10_000.0,
    threads=10,
):
    return SystemSnapshot(
        at=0.0,
        cpu_count=cpu_count,
        load1=load1,
        load_per_cpu=load1 / cpu_count if load1 is not None else None,
        memory_total_mb=8192.0,
        memory_available_mb=memory_available_mb,
        memory_used_pct=50.0,
        disk_free_mb=disk_free_mb,
        threads=threads,
    )


class SystemHealthTests(unittest.TestCase):
    def health(self, **kwargs):
        health = SystemHealth(hard_limit=8, min_free_memory_mb=256, min_free_disk_mb=200)
        snap = snapshot(**kwargs)
        patcher = patch.object(health, "snapshot", return_value=snap)
        self.addCleanup(patcher.stop)
        patcher.start()
        return health

    def test_healthy_host_admits_requested_workers(self):
        health = self.health()
        cap = health.capacity(requested=4)
        self.assertEqual(cap.workers, 4)
        self.assertEqual(cap.additional, 4)
        self.assertEqual(cap.status, "healthy")
        self.assertIn("healthy", cap.reason)

    def test_high_load_throttles_to_one(self):
        health = self.health(load1=16.0, cpu_count=8)  # 2.0 per CPU
        cap = health.capacity(requested=8)
        self.assertEqual(cap.workers, 1)
        self.assertEqual(cap.status, "critical")
        self.assertIn("load", cap.reason)

    def test_elevated_load_is_guarded(self):
        health = self.health(load1=5.6, cpu_count=8)  # 0.7 per CPU
        cap = health.capacity(requested=8)
        self.assertEqual(cap.workers, 7)
        self.assertEqual(cap.status, "guarded")

    def test_low_memory_is_throttled_or_critical(self):
        throttled = self.health(memory_available_mb=400.0)
        cap = throttled.capacity(requested=8)
        self.assertEqual(cap.workers, 2)
        self.assertEqual(cap.status, "throttled")
        critical = self.health(memory_available_mb=120.0)
        cap = critical.capacity(requested=8)
        self.assertEqual(cap.workers, 1)
        self.assertEqual(cap.status, "critical")

    def test_low_disk_is_critical(self):
        health = self.health(disk_free_mb=50.0)
        cap = health.capacity(requested=8)
        self.assertEqual(cap.workers, 1)
        self.assertEqual(cap.status, "critical")
        self.assertIn("disk", cap.reason)

    def test_active_workers_reduce_additional_slots(self):
        health = self.health()
        cap = health.capacity(requested=4, active=3)
        self.assertEqual(cap.workers, 4)
        self.assertEqual(cap.additional, 1)
        self.assertEqual(cap.active, 3)

    def test_reserve_and_release_are_atomic(self):
        health = self.health()
        cap, granted = health.reserve(2)
        self.assertEqual(granted, 2)
        self.assertEqual(health.active(), 2)
        cap, granted = health.reserve(4)
        # hard_limit is 8, requested 4, two already active -> two more.
        self.assertEqual(granted, 2)
        self.assertEqual(health.active(), 4)
        health.release(2)
        self.assertEqual(health.active(), 2)

    def test_stats_shape(self):
        health = self.health()
        stats = health.stats()
        self.assertIn("snapshot", stats)
        self.assertIn("capacity", stats)
        self.assertEqual(stats["active_workers"], 0)


if __name__ == "__main__":
    unittest.main()
