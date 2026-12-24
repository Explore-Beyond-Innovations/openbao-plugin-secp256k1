#!/bin/sh
# Fails unless the given commit is on origin/master: a release is only cut from reviewed code.
set -eu
commit=${1:?usage: on-master.sh <commit>}
git fetch --quiet origin master
if git merge-base --is-ancestor "$commit" origin/master; then
  echo "$commit is on master"
else
  echo "$commit is not on master: refusing to release it" >&2
  exit 1
fi
