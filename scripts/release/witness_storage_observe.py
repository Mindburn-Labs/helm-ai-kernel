#!/usr/bin/python3 -I
"""Forced SSH command installed by the witness operator, alongside a pinned kernel binary.

Install as root-owned /usr/local/libexec/helm-release-witness/observe. The
operator provisions reader.json and signing.seed under /etc/helm-release-witness,
readable by the witness account only. The uploader can name one immutable MinIO
object version. All provider, credential and signing configuration stays here.
"""

import json
import os
import re
import sys


REQUEST = re.compile(
    r"(helm-ai-kernel/v[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}/[0-9a-f]{64}\.tar) "
    r"([0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})",
    re.ASCII,
)
KERNEL = '/usr/local/libexec/helm-release-witness/helm-ai-kernel'
CONFIG = '/etc/helm-release-witness'


def main():
    match = REQUEST.fullmatch(os.environ.get('SSH_ORIGINAL_COMMAND', ''))
    if match is None:
        sys.exit('Expected a release archive key and MinIO version ID')
    key, version = match.groups()
    with open(f'{CONFIG}/reader.json', encoding='utf-8') as file:
        reader = json.load(file)
    env = {
        'PATH': '/usr/bin:/bin',
        'HOME': '/nonexistent',
        'AWS_EC2_METADATA_DISABLED': 'true',
        'AWS_ACCESS_KEY_ID': reader['access_key'],
        'AWS_SECRET_ACCESS_KEY': reader['secret_key'],
    }
    args = [
        '/usr/bin/timeout', '180s', KERNEL, 'evidence', 'witness-storage',
        '--endpoint', 'https://evidence.mindburn.org', '--region', 'us-east-1',
        '--bucket', 'helm-release-evidence', '--prefix', 'helm-ai-kernel/',
        '--min-retention-days', '399', '--signing-key-file', f'{CONFIG}/signing.seed',
        '--key', key, '--version-id', version,
    ]
    os.execve(args[0], args, env)


if __name__ == '__main__':
    main()
