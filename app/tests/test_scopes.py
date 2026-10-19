"""Stop-scope parsing and resolution: no guessing, fail closed."""
import unittest

from elegana.authority import Denied, parse_module_list, parse_scope, resolve_scope

DECLARED = {("sim.recorder", "record_entry"), ("sim.actuator", "pulse")}


class ScopeTests(unittest.TestCase):
    def test_whole_dotted_module(self):
        self.assertEqual(parse_scope("sim.recorder"), ("sim.recorder", "*"))
        self.assertEqual(parse_scope("sim.actuator"), ("sim.actuator", "*"))

    def test_module_and_capability(self):
        self.assertEqual(parse_scope("sim.actuator/pulse"), ("sim.actuator", "pulse"))

    def test_everything(self):
        self.assertEqual(parse_scope("*"), ("*", "*"))

    def test_malformed_refused(self):
        for bad in ["", " sim.recorder", "sim.recorder ", "a/b/c", "sim..recorder", ".sim", "sim.",
                    "Sim.Recorder", "sim.recorder/", "/pulse", "sim recorder", "*/pulse", "x" * 40]:
            with self.subTest(bad=bad), self.assertRaises(Denied):
                parse_scope(bad)

    def test_last_dot_ambiguity_cannot_happen(self):
        # The old dotted format would read "sim.actuator.pulse" ambiguously; now it is a module name
        # that doesn't exist, so it's refused instead of silently stopping nothing.
        m, c = parse_scope("sim.actuator.pulse")
        with self.assertRaises(Denied) as e:
            resolve_scope(m, c, DECLARED)
        self.assertEqual(e.exception.reason, "unknown_scope")

    def test_unknown_targets_refused(self):
        for m, c in [("sim.recorde", "*"), ("sim", "*"), ("sim.actuator", "puls"), ("sim.recorder", "pulse")]:
            with self.subTest(m=m, c=c), self.assertRaises(Denied):
                resolve_scope(m, c, DECLARED)

    def test_known_targets_accepted(self):
        self.assertEqual(resolve_scope("sim.actuator", "*", DECLARED), ("sim.actuator", "*"))
        self.assertEqual(resolve_scope("sim.actuator", "pulse", DECLARED), ("sim.actuator", "pulse"))
        self.assertEqual(resolve_scope("*", "*", DECLARED), ("*", "*"))

    def test_module_list_whitespace(self):
        self.assertEqual(parse_module_list(" sim.recorder , sim.actuator "), ["sim.recorder", "sim.actuator"])
        for bad in ["sim.recorder,,sim.actuator", "sim.recorder,", " , ", "sim recorder"]:
            with self.subTest(bad=bad), self.assertRaises(Denied):
                parse_module_list(bad)


if __name__ == "__main__":
    unittest.main()
