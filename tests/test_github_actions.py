import unittest

from ardoq_sync.utils.github_actions import escape_data, escape_property, workflow_command


class WorkflowCommandTest(unittest.TestCase):
    def test_message_text_cannot_start_a_second_command(self):
        self.assertEqual(escape_data("a\n::error::b%\r"), "a%0A::error::b%25%0D")

    def test_properties_also_escape_their_separators(self):
        self.assertEqual(escape_property("a:b,c\n"), "a%3Ab%2Cc%0A")

    def test_command_with_file_and_title(self):
        self.assertEqual(
            workflow_command("error", "bad\nline", title="Risk links", file="arch/a,b.json"),
            "::error file=arch/a%2Cb.json,title=Risk links::bad%0Aline",
        )

    def test_command_without_properties(self):
        self.assertEqual(workflow_command("warning", "x"), "::warning::x")


if __name__ == "__main__":
    unittest.main()
