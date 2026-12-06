import unittest

from ranwhat import watch


class CallsSaid(unittest.TestCase):
    def setUp(self):
        self.saved = dict(watch._READ)

    def tearDown(self):
        watch._READ.clear()
        watch._READ.update(self.saved)

    def test_says_calls_and_shell(self):
        watch._READ.update(calls=909, shell=189, partial=False)
        self.assertEqual(watch._calls_said(),
                         "909 calls, 189 of them shell commands")

    def test_singular(self):
        watch._READ.update(calls=1, shell=1, partial=False)
        self.assertEqual(watch._calls_said(), "1 call, 1 of them shell command")

    def test_silent_before_a_scan_or_when_partial(self):
        watch._READ.update(calls=0, shell=0, partial=False)
        self.assertEqual(watch._calls_said(), "")
        watch._READ.update(calls=5, shell=0, partial=True)
        self.assertEqual(watch._calls_said(), "")


if __name__ == "__main__":
    unittest.main()
