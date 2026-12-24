# Use the Git paths from one discovery. stat follows the resolved directories
# and lstat binds the checkout's .git entry, including a linked-worktree file.
import hashlib
import os
import subprocess
import sys

for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR"):
    os.environ.pop(name, None)

output = subprocess.check_output(
    ["/usr/bin/git", "rev-parse", "--path-format=absolute", "--show-toplevel",
     "--absolute-git-dir", "--git-common-dir"],
)
top, gitdir, common = output[:-1].split(b"\n")
if top != os.fsencode(sys.argv[1]):
    sys.exit("the requested path is not the top level of its Git checkout")
gitdir, common = os.path.realpath(gitdir), os.path.realpath(common)
inodes = (
    os.stat(top).st_ino,
    os.lstat(os.path.join(top, b".git")).st_ino,
    os.stat(gitdir).st_ino,
    os.stat(common).st_ino,
)
paths = hashlib.sha256(gitdir + b"\0" + common).hexdigest()
print("inode-v2:" + ":".join(map(str, inodes)) + ":" + paths)
