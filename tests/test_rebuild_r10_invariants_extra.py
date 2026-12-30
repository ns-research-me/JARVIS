"""Round 10 extra permanent module-level invariant tests.

Fast, deterministic, offline, and free of real desktop input.  Temporary
directories and mocked OS/OCR/desktop surfaces are used throughout.
"""
import importlib.util
import json
import math
import os
import sys
import threading
import unittest
from email import policy
from email.parser import Parser
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from PIL import Image

from modules.phase3 import Dispatcher
from modules.phase4.autonomy_loop import TimerQueue
from modules.phase4.planner import prepare
from modules.phase5 import memory_sync as sync_module
from modules.phase5 import node_mesh as mesh_module
from modules.phase5 import security as security_module
from modules.vision_engine import VisionEngine

ROOT = Path(__file__).resolve().parents[1]


class InvariantsExtra(unittest.TestCase):
    # ---- 1. planner.prepare -------------------------------------------
    def test_planner_prepare_validates_recipes_strictly(self):
        for name in ("remember", "recall", "classify"):
            with self.subTest(recipe=name):
                self.assertEqual(prepare(name, {"text": "  hello  "}), {"text": "hello"})
                self.assertEqual(prepare(name, {"text": "x" * 8192}), {"text": "x" * 8192})
                for bad_slots in ([], None, "text", 1):
                    with self.assertRaises(ValueError):
                        prepare(name, bad_slots)
                for bad_text in (None, 1, {}, [], "", "   ", "x" * 8193):
                    with self.assertRaises(ValueError):
                        prepare(name, {"text": bad_text})
        for bad_name in (None, 1, [], {}, "unknown", "REMEMBER"):
            with self.assertRaises(ValueError):
                prepare(bad_name, {"text": "hello"})

        self.assertEqual(prepare("memory_summary", {}), {})
        self.assertEqual(prepare("draft_email", {"to": "a@b.c", "subject": "s", "body": "ok"}),
                         {"to": "a@b.c", "subject": "s", "body": "ok"})
        self.assertEqual(prepare("draft_email", {}), {"to": "", "subject": "", "body": ""})
        for field, limit in (("to", 1024), ("subject", 1024), ("body", 200000)):
            with self.subTest(field=field):
                self.assertEqual(prepare("draft_email", {field: "x" * limit})[field], "x" * limit)
                for bad_value in ("x" * (limit + 1), None, 4, False, [], {}):
                    with self.assertRaises(ValueError):
                        prepare("draft_email", {field: bad_value})

        valid_event = {"title": "Meet", "start": "2026-12-12T16:00", "end": "2026-12-12T17:00"}
        self.assertEqual(prepare("draft_event", valid_event), valid_event)
        for field, limit in (("title", 1000), ("start", 64), ("end", 64)):
            with self.subTest(event_field=field):
                self.assertEqual(prepare("draft_event", dict(valid_event, **{field: "x" * limit}))[field],
                                 "x" * limit)
                for bad_value in ("x" * (limit + 1), None, 4, False, [], {}):
                    with self.assertRaises(ValueError):
                        prepare("draft_event", dict(valid_event, **{field: bad_value}))
                missing = dict(valid_event)
                del missing[field]
                with self.assertRaises(ValueError):
                    prepare("draft_event", missing)

    # ---- 2. phase3 Dispatcher drafts ----------------------------------
    def test_phase3_dispatcher_drafts_fail_closed_on_injection(self):
        dispatcher = Dispatcher()
        for action in ("draft_email", "draft_event"):
            with self.subTest(action=action):
                self.assertEqual(dispatcher.handle_intent(action, ["not", "a", "dict"]),
                                 {"ok": False, "error": "invalid_parameters"})
                self.assertEqual(dispatcher.handle_intent(action, None),
                                 {"ok": False, "error": "invalid_parameters"})
        self.assertEqual(dispatcher.handle_intent("unknown", {}),
                         {"ok": False, "error": "unknown_phase3_verb"})

        for field in ("to", "subject", "body"):
            for value in (None, 4, False, {}, []):
                with self.subTest(field=field, value=value):
                    response = dispatcher.handle_intent("draft_email", {field: value})
                    self.assertEqual(response, {"ok": False, "error": "invalid_draft"})
        injections = (
            "a\ncc: test@example.org",
            "reader@example.org\nBcc: evil@example.org",
            "reader@example.org\r\nX-Injected: yes",
        )
        for value in injections:
            with self.subTest(injected_to=value):
                response = dispatcher.handle_intent("draft_email", {"to": value})
                self.assertEqual(response, {"ok": False, "error": "invalid_draft"})
        for value in ("Notes\nBcc: evil@example.org", "Notes\r\nX-Injected: yes"):
            with self.subTest(injected_subject=value):
                response = dispatcher.handle_intent("draft_email", {"subject": value})
                self.assertEqual(response, {"ok": False, "error": "invalid_draft"})
        for value in ("student@", "bad@@", "\t:"):
            with self.subTest(malformed_to=value):
                response = dispatcher.handle_intent("draft_email", {"to": value})
                self.assertEqual(response, {"ok": False, "error": "invalid_draft"})

        payload = {"to": "reader@example.org", "subject": "Notes", "body": "hello"}
        good = dispatcher.handle_intent("draft_email", payload)
        self.assertTrue(good["ok"])
        parsed = Parser(policy=policy.default).parsestr(good["result"])
        self.assertEqual(str(parsed["To"]), "reader@example.org")
        self.assertEqual(str(parsed["Subject"]), "Notes")
        self.assertEqual(parsed.get_content().rstrip("\n"), "hello")
        self.assertIsNone(parsed.get_all("Bcc"))

        for params in (
            {}, {"title": "Meet", "start": "2026-12-12T16:00"},
            {"title": None, "start": "2026-12-12T16:00", "end": "2026-12-12T17:00"},
            {"title": 5, "start": "2026-12-12T16:00", "end": "2026-12-12T17:00"},
            {"title": "   ", "start": "2026-12-12T16:00", "end": "2026-12-12T17:00"},
            {"title": "Meet", "start": "not-a-date", "end": "2026-12-12T17:00"},
            {"title": "Meet", "start": "2026-12-12T17:00", "end": "2026-12-12T17:00"},
            {"title": "Meet", "start": "2026-12-12T18:00", "end": "2026-12-12T17:00"},
        ):
            with self.subTest(event_params=params):
                response = dispatcher.handle_intent("draft_event", params)
                self.assertEqual(response, {"ok": False, "error": "invalid_event"})
        event = dispatcher.handle_intent("draft_event", {
            "title": "  Meet  ",
            "start": "2026-12-12T16:00",
            "end": "2026-12-12T17:00",
        })
        self.assertEqual(event, {"ok": True, "result": {
            "title": "Meet",
            "start": "2026-12-12T16:00:00",
            "end": "2026-12-12T17:00:00",
        }})

    # ---- 3. TimerQueue -------------------------------------------------
    def test_timer_queue_validates_time_ids_cap_and_completion_identity(self):
        queue = TimerQueue()
        for bad_time in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(deadline=bad_time):
                with self.assertRaises(ValueError):
                    queue.register("t", "memory_summary", {}, bad_time, 0.0, True)
            with self.subTest(period=bad_time):
                with self.assertRaises(ValueError):
                    queue.register("t", "memory_summary", {}, 0.0, bad_time, True)
        with self.assertRaises(ValueError):
            queue.register("t", "memory_summary", {}, 0.0, -1.0, True)
        with self.assertRaises(ValueError):
            queue.register("t", "memory_summary", {}, 0.0, 0.0, False)
        for bad_id in (None, 1, "", "   ", [], {}):
            with self.subTest(trigger_id=bad_id):
                with self.assertRaises(ValueError):
                    queue.register(bad_id, "memory_summary", {}, 0.0, 0.0, True)
        self.assertFalse(queue._items)

        capped = TimerQueue()
        for index in range(1000):
            capped.register(f"t{index}", "memory_summary", {}, 0.0, 0.0, True)
        with self.assertRaises(ValueError):
            capped.register("overflow", "memory_summary", {}, 0.0, 0.0, True)
        # Existing trigger ids can still be replaced at the cap.
        capped.register("t0", "memory_summary", {"text": "updated"}, 0.0, 0.0, True)
        self.assertEqual(capped._items["t0"][1], {"text": "updated"})
        self.assertEqual(len(capped._items), 1000)

        # complete() only applies to the exact current item instance.
        q = TimerQueue()
        q.register("one", "memory_summary", {}, 0.0, 0.0, True)
        (key, old_item), = q.due_items()
        stale = tuple(old_item)
        q.register("one", "memory_summary", {"text": "new"}, 0.0, 0.0, True)
        new_item = q._items["one"]
        self.assertIsNot(new_item, old_item)
        q.complete(key, stale)
        self.assertIs(q._items["one"], new_item)
        q.complete(key, old_item)
        self.assertIn("one", q._items)
        q.complete(key, new_item)
        self.assertNotIn("one", q._items)
        self.assertEqual(q._items, {})

        periodic = TimerQueue()
        periodic.register("tick", "memory_summary", {}, 0.0, 20.0, False)
        (key, old_periodic), = periodic.due_items()
        periodic.register("tick", "memory_summary", {"text": "replaced"}, 0.0, 30.0, False)
        replacement = periodic._items["tick"]
        periodic.complete(key, old_periodic)
        self.assertIs(periodic._items["tick"], replacement)
        periodic.complete(key, replacement)
        self.assertIn("tick", periodic._items)
        _, slots, deadline, period = periodic._items["tick"]
        self.assertEqual(slots, {"text": "replaced"})
        self.assertEqual(period, 30.0)
        self.assertGreater(deadline, 20.0)

    # ---- 4. phase5 security --------------------------------------------
    def test_phase5_security_seal_unseal_rejects_tampering_and_bad_json(self):
        key = os.urandom(32)
        message = {"type": "MEMORY_SYNC_REQ", "text": "café 图书馆", "nested": {"n": 1}}
        sealed = security_module.seal(key, message, "route.one")
        self.assertEqual(security_module.unseal(key, sealed, "route.one"), message)
        self.assertNotIn("图书馆".encode("utf-8"), sealed)

        tampered = sealed[:-1] + bytes([sealed[-1] ^ 0x01])
        with self.assertRaises(InvalidTag):
            security_module.unseal(key, tampered, "route.one")
        with self.assertRaises(InvalidTag):
            security_module.unseal(key, sealed, "route.two")
        with self.assertRaises(InvalidTag):
            security_module.unseal(os.urandom(32), sealed, "route.one")

        def sealed_plaintext(plain):
            nonce = os.urandom(12)
            return nonce + AESGCM(key).encrypt(nonce, plain, b"route.one")

        for plain in (
            b'{"a":1,"a":2}',
            b'{"nested":{"a":1,"a":2}}',
            b'{"v":NaN}',
            b'{"v":Infinity}',
            b'{"v":-Infinity}',
        ):
            with self.subTest(plain=plain):
                with self.assertRaises(ValueError):
                    security_module.unseal(key, sealed_plaintext(plain), "route.one")

        with self.assertRaises(ValueError):
            security_module.seal(key, {"v": float("nan")}, "route.one")
        with self.assertRaises(ValueError):
            security_module.seal(key, {"x": "a" * security_module.LIMIT}, "route.one")
        for blob in (b"", b"x" * 27, b"\x00" * (security_module.LIMIT + 29)):
            with self.subTest(blob_length=len(blob)):
                with self.assertRaises(ValueError):
                    security_module.unseal(key, blob, "route.one")

    # ---- 5. vision_engine.extract_all_text ----------------------------
    def test_vision_extract_all_text_region_confidence_bounds_and_malformed_rows(self):
        engine = VisionEngine({})
        image = Image.new("RGB", (100, 50))

        for bad_confidence in (-0.1, 100.1, float("nan"), float("inf"),
                               float("-inf"), "not-a-number", object()):
            with self.subTest(min_confidence=bad_confidence):
                with self.assertRaises(ValueError):
                    engine.extract_all_text(image, min_confidence=bad_confidence)

        for region in ((1, 2, 3), "bad", (0, 0, 0, 5), (0, 0, 5, 0),
                       (0, 0, None, 5), (200, 0, 10, 8), (-10, -10, 5, 5)):
            with self.subTest(region=region):
                with patch.object(engine.api_client, "words") as words:
                    result = engine.extract_all_text(image, region=region)
                    words.assert_not_called()
                self.assertEqual(result["elements"], [])
                self.assertEqual(result["full_text"], "")
                self.assertEqual(result["screen_size"], (100, 50))
                if region in ((200, 0, 10, 8), (-10, -10, 5, 5)):
                    self.assertEqual(result["error"], "")
                else:
                    self.assertEqual(result["error"], "invalid region")

        fractional = {"text": "OK", "left": 2, "top": 3, "width": 9, "height": 7, "conf": 93.4}
        with patch.object(engine.api_client, "words", return_value=[fractional]):
            accepted = engine.extract_all_text(image, min_confidence=93.4)
            rejected = engine.extract_all_text(image, min_confidence=93.5)
        self.assertEqual([e["text"] for e in accepted["elements"]], ["OK"])
        self.assertAlmostEqual(accepted["elements"][0]["confidence"], 93.4)
        self.assertEqual(rejected["elements"], [])

        rows = [
            {"text": "Inside", "left": 0, "top": 0, "width": 100, "height": 50, "conf": 95},
            {"text": "Edge", "left": 90, "top": 40, "width": 10, "height": 10, "conf": 95.0},
            {"text": "NegX", "left": -1, "top": 0, "width": 10, "height": 10, "conf": 95},
            {"text": "NegY", "left": 0, "top": -1, "width": 10, "height": 10, "conf": 95},
            {"text": "Wide", "left": 95, "top": 0, "width": 10, "height": 10, "conf": 95},
            {"text": "Tall", "left": 0, "top": 45, "width": 10, "height": 10, "conf": 95},
            {"text": "ZeroW", "left": 10, "top": 10, "width": 0, "height": 5, "conf": 95},
            {"text": "ZeroH", "left": 10, "top": 10, "width": 5, "height": 0, "conf": 95},
            {"text": "NegW", "left": 10, "top": 10, "width": -5, "height": 5, "conf": 95},
            {"text": "NanConf", "left": 10, "top": 10, "width": 5, "height": 5, "conf": "nan"},
            {"text": "InfConf", "left": 10, "top": 10, "width": 5, "height": 5, "conf": "inf"},
            {"text": 7, "left": 10, "top": 10, "width": 5, "height": 5, "conf": 95},
            {"text": "", "left": 10, "top": 10, "width": 5, "height": 5, "conf": 95},
            {"text": "   ", "left": 10, "top": 10, "width": 5, "height": 5, "conf": 95},
            {"text": "BadLeft", "left": "?", "top": 10, "width": 5, "height": 5, "conf": 95},
            {"text": "MissingConf", "left": 0, "top": 0, "width": 5, "height": 5},
            {}, None, "junk", 42, [], [1, 2, 3],
        ]
        with patch.object(engine.api_client, "words", return_value=rows):
            result = engine.extract_all_text(image)
        self.assertEqual([e["text"] for e in result["elements"]], ["Inside", "Edge"])
        self.assertEqual(result["full_text"], "Inside Edge")
        for element in result["elements"]:
            self.assertGreaterEqual(element["x"], 0)
            self.assertGreaterEqual(element["y"], 0)
            self.assertLessEqual(element["x"] + element["width"], 100)
            self.assertLessEqual(element["y"] + element["height"], 50)

        with patch.object(engine.api_client, "words", side_effect=RuntimeError("ocr down")):
            failed = engine.extract_all_text(image)
        self.assertEqual(failed["elements"], [])
        self.assertEqual(failed["full_text"], "")
        self.assertIn("ocr down", failed["error"])

    # ---- 6. human_mouse invariants -------------------------------------
    def test_human_mouse_bounds_stop_check_and_drag_cleanup(self):
        class FakePoint:
            def __init__(self, x, y):
                self.x, self.y = x, y

        class FakePyAutoGUI:
            FAILSAFE = True
            PAUSE = 0.1

            def __init__(self):
                self.calls = []
                self._pos = (500, 500)

            def size(self):
                return (1920, 1080)

            def position(self):
                return FakePoint(*self._pos)

            def moveTo(self, x=None, y=None, duration=0.0, **_kwargs):
                self.calls.append(("moveTo", x, y))
                if x is not None and y is not None:
                    self._pos = (x, y)

            def mouseDown(self, x=None, y=None, button="left", **_kwargs):
                self.calls.append(("mouseDown", button))

            def mouseUp(self, x=None, y=None, button="left", **_kwargs):
                self.calls.append(("mouseUp", button))

            def write(self, message, interval=0.0, **_kwargs):
                self.calls.append(("write", message))

            def hotkey(self, *args, **_kwargs):
                self.calls.append(("hotkey", args))

        fake = FakePyAutoGUI()
        spec = importlib.util.spec_from_file_location("_r10_human_mouse_extra", ROOT / "human_mouse.py")
        module = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {"pyautogui": fake}):
            spec.loader.exec_module(module)

        self.assertEqual(module._safe_coord("junk", 100), 0.0)
        self.assertEqual(module._safe_coord(float("nan"), 100), 0.0)
        self.assertEqual(module._safe_coord(float("inf"), 100), 100.0)
        self.assertEqual(module._safe_coord(float("-inf"), 100), 0.0)
        self.assertEqual(module._safe_coord("5.5", 100), 5.5)
        self.assertEqual(module._safe_coord(42, 100), 42.0)

        mouse = module.HumanMouse()
        self.assertEqual((mouse.screen_width, mouse.screen_height), (1920, 1080))

        fake.calls.clear()
        with patch.object(module.time, "sleep", lambda *_a, **_k: None):
            self.assertFalse(mouse.type_like_human("abcdef", wpm=600,
                                                   stop_check=lambda: True))
            self.assertEqual([c[1] for c in fake.calls if c[0] == "write"], [])

        fake.calls.clear()
        checks = iter([False, True, False, False])
        with patch.object(module.time, "sleep", lambda *_a, **_k: None):
            self.assertFalse(mouse.type_like_human("abcd", wpm=600,
                                                   stop_check=lambda: next(checks, True)))
        self.assertEqual([c[1] for c in fake.calls if c[0] == "write"], ["a"])

        fake.calls.clear()
        with patch.object(module.time, "sleep", lambda *_a, **_k: None):
            self.assertTrue(mouse.type_like_human("ab", wpm=600, stop_check=lambda: False))
        self.assertEqual([c[1] for c in fake.calls if c[0] == "write"], ["a", "b"])

        # drag_to must release the button even when movement fails mid-drag.
        moves = {"count": 0}

        def interrupted_move_to(_x, _y, duration=None):
            moves["count"] += 1
            if moves["count"] >= 2:
                raise RuntimeError("move interrupted")

        mouse.move_to = interrupted_move_to
        fake.calls.clear()
        with patch.object(module.time, "sleep", lambda *_a, **_k: None):
            with self.assertRaises(RuntimeError):
                mouse.drag_to(10, 10, 20, 20)
        names = [call[0] for call in fake.calls]
        self.assertEqual(names.count("mouseDown"), 1)
        self.assertEqual(names.count("mouseUp"), 1)
        self.assertLess(names.index("mouseDown"), names.index("mouseUp"))

        # A normal drag also leaves the button released exactly once.
        moves["count"] = -10
        fake.calls.clear()
        with patch.object(module.time, "sleep", lambda *_a, **_k: None):
            mouse.drag_to(10, 10, 20, 20)
        names = [call[0] for call in fake.calls]
        self.assertEqual(names.count("mouseDown"), 1)
        self.assertEqual(names.count("mouseUp"), 1)
        self.assertLess(names.index("mouseDown"), names.index("mouseUp"))

    # ---- 7. node_mesh constructor validation ---------------------------
    def test_node_mesh_constructor_validation_and_no_symlink_dir(self):
        temp = TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        key = os.urandom(32)
        state = root / "state"
        cases = [
            ("", {"b": key}),
            ("a b", {"b": key}),
            ("a.b", {"b": key}),
            ("a" * 49, {"b": key}),
            ("é", {"b": key}),
            (1, {"b": key}),
            (None, {"b": key}),
            ("a", {"bad id": key}),
            ("a", {"b" * 49: key}),
            ("a", {"": key}),
            ("a", {"A": key}),
            ("a", {"b": key, "B": os.urandom(32)}),
            ("a", {"b": key, "c": key}),
            ("a", {"b": b"k" * 31}),
            ("a", {"b": b"k" * 33}),
            ("a", {"b": b""}),
            ("a", {"b": "k" * 32}),
            ("a", {"b": None}),
            ("a", {"b": bytearray(key)}),
        ]
        for index, (node_id, peers) in enumerate(cases):
            directory = root / f"case{index}"
            with self.subTest(node_id=node_id, peers=list(peers)):
                with self.assertRaises(ValueError):
                    mesh_module.MeshNode(node_id, directory, peers, state_dir=state)
                self.assertFalse(directory.exists())

        valid_dir = root / "valid"
        node = mesh_module.MeshNode("Node_1", valid_dir,
                                    {"peer-2": key}, state_dir=state)
        self.addCleanup(node.close)
        self.assertEqual([peer.peer_id for peer in node.get_peers()], ["peer-2"])
        self.assertTrue(valid_dir.is_dir())

        target = root / "target"
        target.mkdir()
        link = root / "link"
        try:
            link.symlink_to(target, target_is_directory=True)
        except (OSError, NotImplementedError):
            link = None
        if link is not None:
            with self.assertRaisesRegex(ValueError, "symlink"):
                mesh_module.MeshNode("a", link, {"b": key}, state_dir=state)

    # ---- 8. memory_sync limits and timeouts ----------------------------
    def test_memory_sync_rejects_invalid_limits_timeouts_without_send(self):
        for good in (1, 0.01, 0.5, 5.0, threading.TIMEOUT_MAX):
            with self.subTest(valid_timeout=good):
                self.assertTrue(sync_module._valid_timeout(good))
        for bad in (0, 0.0, -1, -0.5, True, False, None, "1", "nan",
                    float("nan"), float("inf"), float("-inf"),
                    threading.TIMEOUT_MAX * 2):
            with self.subTest(invalid_timeout=bad):
                self.assertFalse(sync_module._valid_timeout(bad))

        sync = sync_module.MemorySynchronizer.__new__(sync_module.MemorySynchronizer)
        node = Mock()
        node.node_id = "a"
        node.send = Mock(return_value=True)
        sync.mesh_node = node
        consolidator = Mock()
        consolidator.list_episodes.return_value = []
        consolidator.list_patterns.return_value = []
        sync.consolidator = consolidator
        sync._lock = threading.RLock()
        sync._pending_requests = {}
        sync._closed = False

        for bad_top_k in (0, -1, -10, True, False, None, 1.5, "2", float("inf")):
            with self.subTest(top_k=bad_top_k):
                self.assertEqual(
                    sync.query_peer_memory("b", "query", top_k=bad_top_k, timeout=0.05), [])
                self.assertEqual(sync.retrieve_mesh_memory("query", top_k=bad_top_k), [])
                node.send.assert_not_called()
                self.assertEqual(sync._pending_requests, {})

        for bad_query in ("", "   ", None, 5, []):
            with self.subTest(query=bad_query):
                self.assertEqual(
                    sync.query_peer_memory("b", bad_query, top_k=1, timeout=0.05), [])
                node.send.assert_not_called()
                self.assertEqual(sync._pending_requests, {})

        for bad_timeout in (0, 0.0, -1, True, None, "1", float("nan"),
                            float("inf"), float("-inf")):
            with self.subTest(timeout=bad_timeout):
                self.assertEqual(
                    sync.query_peer_memory("b", "query", top_k=1, timeout=bad_timeout), [])
                report = sync.sync_with_peer("b", timeout=bad_timeout)
                self.assertFalse(report.success)
                node.send.assert_not_called()
                self.assertEqual(sync._pending_requests, {})

        # A bad peer wait keeps local results and performs no peer send.
        consolidator.list_episodes.return_value = []
        for bad_wait in (0, -1, True, None, "1", float("nan"), float("inf")):
            with self.subTest(peer_timeout=bad_wait):
                self.assertEqual(sync.retrieve_mesh_memory("query", peer_timeout=bad_wait), [])
                node.send.assert_not_called()


if __name__ == "__main__":
    unittest.main()
