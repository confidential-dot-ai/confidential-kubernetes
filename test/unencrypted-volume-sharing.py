"""Kernel test on a new disposable unencrypted EROFS/dm-verity fixture only.

Run as root on a test host with veritysetup, dmsetup, mkfs.erofs, mount and
loop devices. Never opens, unmounts or closes an existing device. It builds the
image in place as `c8s volume create --unencrypted` does, then opens it as
volumed does: one dm-verity mapping per reader, loaded with dmsetup straight on
the device, with the root hash in its UUID.
"""
import datetime
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import traceback
import uuid

assert os.geteuid() == 0
os.umask(0o077)
tag = 'ci-unenc-share-' + uuid.uuid4().hex[:16]
root = Path('/run') / tag
root.mkdir(mode=0o700)
opened = []
mounted = []
loop = None
stage = 'prepare'
report = {'checkedAt': datetime.datetime.now(datetime.timezone.utc).isoformat(),
          'disposableFixtureOnly': True, 'checks': {}}


def command(args, required=True):
    result = subprocess.run(args, capture_output=True, timeout=25,
                            env={**os.environ, 'DM_DISABLE_UDEV': '1'})
    if required and result.returncode:
        report['failedCommand'] = args[0]
        report['failedCode'] = result.returncode
        raise RuntimeError('fixture command failed')
    return result


def close(name):
    command(['dmsetup', 'remove', name])
    opened.remove(name)


def verity(name, digest, required=True):
    assert not os.path.lexists('/dev/mapper/' + name)
    table = f'0 {blocks * 8} verity 1 {loop} {loop} 4096 4096 {blocks} {offset // 4096} sha256 {digest} {salt}'
    result = command(['dmsetup', 'create', name, '--readonly', '--uuid', f'C8S-VERITY-{digest}-{name}',
        '--readahead', '8192', '--table', table], required=required)
    if result.returncode == 0:
        opened.append(name)
    return result


def sysfs(name):
    device = os.stat('/dev/mapper/' + name).st_rdev
    return Path(f'/sys/dev/block/{os.major(device)}:{os.minor(device)}')


def build(source, image, salt):
    image.touch()
    command(['mkfs.erofs', '-U', '00000000-0000-0000-0000-000000000000', '-T', '0', str(image), str(source)])
    size = image.stat().st_size
    assert size % 4096 == 0
    formatted = command(['veritysetup', 'format', str(image), str(image), '--no-superblock',
        '--format', '1', '--hash', 'sha256', '--data-block-size', '4096', '--hash-block-size', '4096',
        '--data-blocks', str(size // 4096), '--hash-offset', str(size)] + (['--salt', salt] if salt else []))
    text = formatted.stdout.decode()
    return (size, re.search(r'^Root hash:\s*([0-9a-f]+)$', text, re.M).group(1),
            re.search(r'^Salt:\s*([0-9a-f]+)$', text, re.M).group(1))


def mount(name, target):
    target.mkdir(exist_ok=True)
    command(['mount', '-t', 'erofs', '-o', 'ro', '/dev/mapper/' + name, str(target)])
    mounted.append(target)


def unmount(target):
    command(['umount', str(target)])
    mounted.remove(target)


try:
    source = root / 'input'
    source.mkdir()
    payload = b'Public disposable C8s unencrypted sharing fixture.\n' * 1024
    (source / 'fixture').write_bytes(payload)
    image = root / 'image'
    offset, root_hash, salt = build(source, image, None)
    blocks = offset // 4096

    stage = 'reproducible-root-hash'
    fixed = 'c8' * 32
    copy = root / 'input-copy'
    shutil.copytree(source, copy)
    os.utime(copy / 'fixture', (1, 1))
    report['checks']['fixedSaltReproducesRootHash'] = (
        build(source, root / 'image-1', fixed)[1] == build(copy, root / 'image-2', fixed)[1])
    loop = command(['losetup', '--find', '--show', '--read-only', str(image)]).stdout.decode().strip()
    actual = command(['losetup', '--noheadings', '--output', 'BACK-FILE', loop]).stdout.decode().strip()
    assert actual == str(image), 'loop does not belong to this fixture'

    a, b = tag + '-a', tag + '-b'
    stage = 'first-reader'
    verity(a, root_hash)
    mount(a, root / 'mount-a')

    stage = 'second-reader'
    verity(b, root_hash)
    mount(b, root / 'mount-b')
    report['checks']['twoReadersMatch'] = all(
        (root / m / 'fixture').read_bytes() == payload for m in ['mount-a', 'mount-b'])
    report['checks']['verityReadOnly'] = all(
        command(['blockdev', '--getro', '/dev/mapper/' + n]).stdout.strip() == b'1' for n in [a, b])
    report['checks']['uuidCarriesRootHash'] = all(
        (sysfs(n) / 'dm/uuid').read_text().strip() == f'C8S-VERITY-{root_hash}-{n}' for n in [a, b])
    report['checks']['readAhead4MiB'] = all(
        (sysfs(n) / 'queue/read_ahead_kb').read_text().strip() == '4096' for n in [a, b])

    stage = 'shared-mapping'
    mount(a, root / 'mount-a2')
    report['checks']['oneMappingTwoMountsShareASuperblock'] = (
        os.stat(root / 'mount-a').st_dev == os.stat(root / 'mount-a2').st_dev)
    unmount(root / 'mount-a2')
    report['checks']['oneMountClosingLeavesTheOtherReading'] = (root / 'mount-a' / 'fixture').read_bytes() == payload
    mount(a, root / 'holder')
    unmount(root / 'mount-a')
    mount(a, root / 'mount-a')
    report['checks']['heldMappingRemountsAfterItsLastPod'] = (root / 'mount-a' / 'fixture').read_bytes() == payload
    unmount(root / 'holder')

    stage = 'replace-first-reader'
    unmount(root / 'mount-a')
    close(a)
    verity(a, root_hash)
    mount(a, root / 'mount-a')
    report['checks']['replacementWhileOtherReaderMounted'] = all(
        (root / m / 'fixture').read_bytes() == payload for m in ['mount-a', 'mount-b'])

    stage = 'wrong-root-hash'
    bad = tag + '-bad'
    wrong = '%064x' % (int(root_hash, 16) ^ 1)
    opened_bad = verity(bad, wrong, required=False)
    rejected = opened_bad.returncode != 0
    if not rejected:
        rejected = command(['dd', 'if=/dev/mapper/' + bad, 'of=/dev/null', 'bs=4096',
                            'count=1', 'iflag=direct', 'status=none'], required=False).returncode != 0
    report['checks']['wrongRootHashRejected'] = rejected
    report['allPassed'] = all(report['checks'].values())
except Exception as error:
    report.update(allPassed=False, failedStage=stage, errorType=type(error).__name__,
                  failedLine=traceback.extract_tb(error.__traceback__)[-1].lineno)
finally:
    failures = 0
    for target in reversed(mounted):
        failures += command(['umount', str(target)], required=False).returncode != 0
    for name in reversed(opened):
        failures += command(['dmsetup', 'remove', name], required=False).returncode != 0
    if loop:
        failures += command(['losetup', '--detach', loop], required=False).returncode != 0
    report['cleanupPassed'] = failures == 0
    if not failures:
        shutil.rmtree(root)
    print(json.dumps(report))
    raise SystemExit(0 if report.get('allPassed') and report['cleanupPassed'] else 1)
