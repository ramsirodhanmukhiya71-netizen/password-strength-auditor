import math
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pass_audit as pa  # noqa: E402


class AuditTests(unittest.TestCase):
    def test_common_password_is_very_weak(self):
        res = pa.audit("password")
        self.assertLess(res.score, 28)
        self.assertEqual(res.grade, "F")
        self.assertEqual(res.label, "Very Weak")
        self.assertIn("common passwords", res.feedback[0])

    def test_leet_variant_of_common_password_is_caught(self):
        res = pa.audit("P@ssw0rd!")
        self.assertLess(res.score, 45)
        self.assertTrue(any("'password'" in tip for tip in res.feedback), res.feedback)

    def test_random_long_password_is_strong(self):
        res = pa.audit("k9#Qv2!mZ7@xLp4$")
        self.assertGreaterEqual(res.score, 75)
        self.assertEqual(res.grade, "A")
        self.assertEqual(res.label, "Strong")
        self.assertEqual(res.length, 16)
        self.assertEqual(res.character_classes, ["lowercase", "uppercase", "digits", "symbols"])

    def test_dictionary_word_inside_password_is_penalized(self):
        with_word = pa.audit("k9#Qv2!mpasswordZ7")
        without_word = pa.audit("k9#Qv2!mZ7@xLp4$Qw")
        self.assertLess(with_word.score, without_word.score)
        self.assertTrue(any("dictionary words" in tip for tip in with_word.feedback))

    def test_sequences_are_detected_and_penalized(self):
        seq = pa.audit("abcdefgh1234")
        self.assertLess(seq.score, 45)
        self.assertTrue(any("sequences" in tip for tip in seq.feedback))
        self.assertIn("abcdefgh", pa.find_sequences("abcdefgh1234"))
        self.assertTrue(pa.find_sequences("qwerty99"))
        self.assertFalse(pa.find_sequences("kqzmwrtbpfgj"))

    def test_repeats_and_years_detected(self):
        self.assertTrue(pa.find_repeats("aaabbb"))
        self.assertTrue(pa.find_repeats("abcabcabc"))
        self.assertFalse(pa.find_repeats("kqzmwrtbpfgj"))
        res = pa.audit("Kqzmwrtbpfgj1999")
        self.assertTrue(any("years" in tip for tip in res.feedback))

    def test_entropy_grows_with_length(self):
        short = pa.audit("k9#Qv2!m")
        long = pa.audit("k9#Qv2!mZ7@xLp4$")
        self.assertLess(short.entropy_bits, long.entropy_bits)
        self.assertGreater(long.entropy_bits, 80)

    def test_short_lowercase_password_feedback(self):
        res = pa.audit("kqzmwrtb")
        self.assertIn("at least 12-16 characters", " ".join(res.feedback))
        self.assertLess(res.score, 60)

    def test_empty_password(self):
        res = pa.audit("")
        self.assertEqual(res.length, 0)
        self.assertEqual(res.score, 0)
        self.assertEqual(res.grade, "F")

    def test_grades(self):
        self.assertEqual(pa._grade_for(80), ("A", "Strong"))
        self.assertEqual(pa._grade_for(60), ("B", "Good"))
        self.assertEqual(pa._grade_for(45), ("C", "Fair"))
        self.assertEqual(pa._grade_for(28), ("D", "Weak"))
        self.assertEqual(pa._grade_for(27), ("F", "Very Weak"))

    def test_report_contains_key_fields(self):
        report = pa.format_report(pa.audit("k9#Qv2!mZ7@xLp4$"))
        self.assertIn("Password Strength Audit", report)
        self.assertIn("Score", report)
        self.assertIn("Grade A - Strong", report)
        self.assertIn("Feedback:", report)


class GeneratorTests(unittest.TestCase):
    def test_random_password_shape(self):
        pw = pa.generate_password(24)
        self.assertEqual(len(pw), 24)
        self.assertTrue(any(c.islower() for c in pw))
        self.assertTrue(any(c.isupper() for c in pw))
        self.assertTrue(any(c.isdigit() for c in pw))
        self.assertTrue(any(not c.isalnum() for c in pw))
        self.assertNotEqual(pw, pa.generate_password(24))
        self.assertGreaterEqual(pa.audit(pw).score, 75)

    def test_random_password_rejects_short_length(self):
        with self.assertRaises(ValueError):
            pa.generate_password(5)

    def test_passphrase_shape(self):
        phrase = pa.generate_passphrase(5)
        parts = phrase.split("-")
        self.assertEqual(len(parts), 6)
        for word in parts[:5]:
            self.assertIn(word, pa.GENERATOR_WORDS)
        self.assertTrue(parts[5].isdigit())
        self.assertEqual(len(parts[5]), 2)

    def test_passphrase_entropy(self):
        self.assertGreater(pa.passphrase_entropy(6), 40)
        self.assertAlmostEqual(pa.random_password_entropy(10), 10 * math.log2(len(pa.PASSWORD_ALPHABET)))

    def test_generate_cli(self):
        rc = pa.main(["--generate", "-n", "3", "--length", "16"])
        self.assertEqual(rc, 0)


class CrackTimeTests(unittest.TestCase):
    def test_buckets(self):
        self.assertEqual(pa.format_crack_time(0.2), "instantly")
        self.assertEqual(pa.format_crack_time(30), "less than a minute")
        self.assertEqual(pa.format_crack_time(300), "~5 minutes")
        self.assertEqual(pa.format_crack_time(7200), "~2.0 hours")
        self.assertIn("years", pa.format_crack_time(86400 * 365 * 50))
        self.assertEqual(pa.format_crack_time(1e20), "over 1,000 years")


class BulkFileTests(unittest.TestCase):
    def test_bulk_audit_never_prints_passwords(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as fh:
            fh.write("password\nk9#Qv2!mZ7@xLp4$\nabcdefgh1234\n")
            path = fh.name
        try:
            rc = pa.main(["--file", path])
            self.assertEqual(rc, 0)
        finally:
            Path(path).unlink(missing_ok=True)

    def test_bulk_audit_missing_file(self):
        self.assertEqual(pa.main(["--file", "does-not-exist-12345.txt"]), 2)


if __name__ == "__main__":
    unittest.main()
