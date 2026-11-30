from detectors.portscan import PortScanDetector
from detectors.arpwatch import ArpWatch

def test_fast_scan_triggers():
    d = PortScanDetector(window=10, threshold=15)
    results = [d.process("10.0.0.9", "10.0.0.2", p, now=100) for p in range(1, 21)]
    assert results[0] is False
    assert results[-1] is True

def test_slow_scan_is_ignored():
    d = PortScanDetector(window=10, threshold=15)
    results = [d.process("10.0.0.9", "10.0.0.2", p, now=100 + p * 5) for p in range(1, 21)]
    assert not any(results)

def test_few_ports_is_normal():
    d = PortScanDetector(window=10, threshold=15)
    results = [d.process("10.0.0.9", "10.0.0.2", p, now=100) for p in (80, 443, 22)]
    assert not any(results)

def test_arp_first_sighting_is_not_alert():
    w = ArpWatch()
    assert w.process("10.0.0.1", "aa:aa:aa:aa:aa:aa") is None

def test_arp_same_mac_is_not_alert():
    w = ArpWatch()
    w.process("10.0.0.1", "aa:aa:aa:aa:aa:aa")
    assert w.process("10.0.0.1", "AA:AA:AA:AA:AA:AA") is None

def test_arp_mac_change_detected():
    w = ArpWatch()
    w.process("10.0.0.1", "aa:aa:aa:aa:aa:aa")
    assert w.process("10.0.0.1", "bb:bb:bb:bb:bb:bb") == "aa:aa:aa:aa:aa:aa"
