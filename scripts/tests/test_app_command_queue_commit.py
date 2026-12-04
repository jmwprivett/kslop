import pathlib
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[2]
SOURCE = ROOT / "Cyanide" / "AppDelegate.m"


class AppCommandQueueCommitTests(unittest.TestCase):
    def test_saved_queue_command_uses_package_queue_admission(self):
        source = SOURCE.read_text()
        start = source.index('if ([cmd isEqualToString:@"commit-saved-queue"])')
        end = source.index("UIBackgroundTaskIdentifier task = CNDCmdBeginProbeTask", start)
        body = source[start:end]
        self.assertIn("before.canCommit", body)
        self.assertIn("[queue commit]", body)
        self.assertIn("queue.commitInFlight", body)
        self.assertNotIn("settings_run_pending_actions", body)

    def test_saved_queue_command_is_url_whitelisted(self):
        source = SOURCE.read_text()
        whitelist = source[source.index("BOOL CNDHandleCommandURL"):]
        self.assertIn('@"commit-saved-queue"', whitelist)


if __name__ == "__main__":
    unittest.main()
