"""Disposable member-gate fixture. Only temporary data inside the test workspace."""
import os, hashlib, sys, tempfile, errno
owner = sys.argv[2] if len(sys.argv) == 3 else "gate-test-owner"
assert owner in ("gate-test-owner", "approved-owner")
path = os.path.join(sys.argv[1], 'members', hashlib.sha256(owner.encode()).hexdigest(), 'data', 'workspaces')
with tempfile.TemporaryFile(dir=path) as file:
    for line in sys.stdin:
        file.truncate(0)
        stat = os.statvfs(path)
        assert stat.f_blocks == 16384 and stat.f_frsize == 4096 and stat.f_files == 16384
        goal = int(line)
        if goal == -2:
            with tempfile.TemporaryDirectory(dir=path) as folder:
                for idx in range(os.statvfs(path).f_favail):
                    with open(os.path.join(folder,str(idx)), "xb"):
                        pass
                assert os.statvfs(path).f_favail == 0 and os.statvfs(path).f_bavail > 0
                try:
                    with open(os.path.join(folder,"overflow"), "xb"):
                        raise AssertionError("inode quota exceeded")
                except OSError as e:
                    assert e.errno in (errno.EDQUOT, errno.ENOSPC)
                    print("XFS file creation rejected:", errno.errorcode[e.errno], file=sys.stderr)
                print("ok",flush=True)
                if not sys.stdin.readline():
                    break
        elif goal < 0:
            # XFS reserves extra metadata for fallocate. Fill the tail with real writes.
            os.posix_fallocate(file.fileno(),0,(stat.f_bavail-32)*4096)
            for _ in range(32):
                assert os.pwrite(file.fileno(), b'x'*4096, os.fstat(file.fileno()).st_size)==4096
                os.fsync(file.fileno())
            assert os.statvfs(path).f_bavail == 0
            try:
                os.pwrite(file.fileno(), b'x', os.fstat(file.fileno()).st_size)
                os.fsync(file.fileno())
                raise AssertionError("write beyond entitlement succeeded")
            except OSError as e:
                assert e.errno in (errno.EDQUOT, errno.ENOSPC)
                print('XFS write rejected:',errno.errorcode[e.errno],file=sys.stderr)
        elif goal > 0:
            os.posix_fallocate(file.fileno(), 0, goal*4096)
        print('ok', flush=True)
