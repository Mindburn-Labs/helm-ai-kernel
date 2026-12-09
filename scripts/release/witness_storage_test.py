#!/usr/bin/env python3
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import witness_storage_observe as observer


class StorageWitnessCommandTest(unittest.TestCase):
    key = 'helm-ai-kernel/v0.13.1/' + 'a' * 64 + '.tar'
    version = 'a310d366-46b1-48f1-938e-8aa9b0db629c'

    def test_only_key_and_version_cross_the_ssh_boundary(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / 'reader.json').write_text(json.dumps({'access_key': 'reader', 'secret_key': 'test'}))
            env = {'SSH_ORIGINAL_COMMAND': f'{self.key} {self.version}', 'AWS_ENDPOINT_URL': 'https://other.invalid'}
            with patch.object(observer, 'CONFIG', directory), patch.dict(observer.os.environ, env), patch.object(observer.os, 'execve') as execute:
                observer.main()
        _, args, child_env = execute.call_args.args
        self.assertEqual(args[-4:], ['--key', self.key, '--version-id', self.version])
        self.assertIn('https://evidence.mindburn.org', args)
        self.assertIn('helm-release-evidence', args)
        self.assertEqual(child_env['AWS_ACCESS_KEY_ID'], 'reader')
        self.assertNotIn('AWS_ENDPOINT_URL', child_env)

    def test_rejects_other_commands_before_reading_credentials(self):
        for command in ('id', f'../{self.key} {self.version}', f'{self.key} null',
                        f'{self.key} {self.version}\n', f'{self.key} {self.version} --endpoint other'):
            with self.subTest(command=command), patch.dict(observer.os.environ, {'SSH_ORIGINAL_COMMAND': command}):
                with self.assertRaises(SystemExit):
                    observer.main()


if __name__ == '__main__':
    unittest.main()
