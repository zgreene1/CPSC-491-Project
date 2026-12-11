
"""TEST-16: Scanner performance and repeatability regression tests."""

import time
import tracemalloc

import pytest

import scanner_Port_Scanner as tcp
import scanner_Service_Fingerprint as fingerprint

from scanner_Host_Discovery import Device
from test02_accuracy_support import LocalFixtureLab


LOOPBACK = Device(
    ip="127.0.0.1",
    mac="local",
    source="test16",
    last_seen="test16",
)


@pytest.mark.parametrize("workers", [1, 4])
def test_repeated_scans_are_consistent(workers):
    """Verify scan accuracy across repeated controlled workloads."""

    with LocalFixtureLab(("ssh", "apache", "nginx")) as lab:
        expected = {
            (item.port, item.service, item.product, item.version)
            for item in lab.fixtures
        }

        ports = sorted(item.port for item in lab.fixtures)

        for run in range(1, 4):
            start = time.perf_counter()
            cpu_start = time.process_time()

            tracemalloc.start()

            try:
                results = tcp.scan_open_ports(
                    devices=[LOOPBACK],
                    ports=ports,
                    timeout=0.8,
                    workers=workers,
                )

                identified = fingerprint.fingerprint_services(
                    results,
                    timeout=0.9,
                    workers=workers,
                )

                _, peak_memory = tracemalloc.get_traced_memory()

            finally:
                tracemalloc.stop()

            duration = time.perf_counter() - start
            cpu_duration = time.process_time() - cpu_start

            actual = {
                (item.port, item.service, item.product, item.version)
                for item in identified
            }

            print(
                f"Run={run} | Workers={workers} | "
                f"Ports={len(ports)} | "
                f"Duration={duration:.4f}s | "
                f"CPU={cpu_duration:.4f}s | "
                f"Peak Python memory={peak_memory / 1024:.2f} KiB"
            )

            assert len(results) == len(expected)
            assert len(identified) == len(expected)
            assert all(
                item.protocol == "tcp" and item.state == "open"
                for item in results
            )
            assert actual == expected
