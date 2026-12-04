#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""git push 端点被网络拦截时的兜底：用 GitHub Git Data API 同步本地内容到远端。

背景：github.com:443 的 git-smart-http 端点可能被网络 reset，但 api.github.com 可达。
本脚本不依赖本地 origin/main 引用，也不要求远端 commit 对象在本地存在，
而是直接对比「本地 HEAD 的文件树」和「远端 main 的文件树」的 blob sha（基于内容）：
  - 内容相同的文件一律跳过（即使 commit 历史不同）
  - 只把真正新增/修改/删除的文件，一次性 tree -> commit -> update ref 提交
只产生 1 个 commit 和 1 次 Actions 部署，等同一次 git push。

认证：走 gh auth token（本机 gh 已授权），脚本不读取、不保存任何凭据。
用法：
  python tools/push_via_api.py                 # 同步到 henan808/pwn-notes 的 main
  python tools/push_via_api.py --dry            # 只列出差异
  python tools/push_via_api.py -m "commit msg"  # 自定义 commit message
"""
import base64
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def find_gh():
    p = os.environ.get('PWN_NOTES_GH')
    if p and os.path.isfile(p):
        return p
    cmd = 'where' if os.name == 'nt' else 'which'
    name = 'gh.exe' if os.name == 'nt' else 'gh'
    found = subprocess.run([cmd, name], capture_output=True, text=True)
    if found.returncode == 0 and found.stdout.strip():
        return found.stdout.strip().splitlines()[0]
    base = os.path.expanduser('~') + '/AppData/Local/Microsoft/WinGet/Packages'
    if os.path.isdir(base):
        for d in os.listdir(base):
            if d.lower().startswith('github.cli'):
                c = os.path.join(base, d, 'bin', 'gh.exe')
                if os.path.isfile(c):
                    return c
    return 'gh'


GH = find_gh()
REPO = 'henan808/pwn-notes'
DRY = '--dry' in sys.argv
MSG = None
if '-m' in sys.argv:
    i = sys.argv.index('-m')
    if i + 1 < len(sys.argv):
        MSG = sys.argv[i + 1]


def git(args, check=True):
    r = subprocess.run(['git'] + args, cwd=ROOT, capture_output=True)
    out = r.stdout.decode('utf-8', 'replace')
    err = r.stderr.decode('utf-8', 'replace')
    if check and r.returncode != 0:
        raise RuntimeError('git %s: %s' % (' '.join(args), (err or out).strip()))
    return out


def api(method, path, data=None):
    cmd = [GH, 'api', '-X', method, path]
    if data is not None:
        payload = json.dumps(data, ensure_ascii=False)
        p = subprocess.run(cmd + ['--input', '-'], input=payload.encode('utf-8'),
                           cwd=ROOT, capture_output=True)
    else:
        p = subprocess.run(cmd, cwd=ROOT, capture_output=True)
    out = p.stdout.decode('utf-8', 'replace').strip()
    err = p.stderr.decode('utf-8', 'replace').strip()
    if p.returncode != 0:
        raise RuntimeError('api %s %s: %s' % (method, path, (err or out)[-400:]))
    return out


def local_tree():
    """本地 HEAD 跟踪的文件：{path: (mode, sha)}，-z 避免中文路径被转义。"""
    raw = subprocess.run(['git', 'ls-tree', '-r', '-z', 'HEAD'], cwd=ROOT,
                         capture_output=True).stdout
    result = {}
    for entry in raw.split(b'\x00'):
        if not entry:
            continue
        head, path = entry.split(b'\t', 1)
        mode, typ, sha = head.decode('ascii').split()
        if typ != 'blob':
            continue
        result[path.decode('utf-8', 'surrogateescape')] = (mode, sha)
    return result


def remote_tree(commit_sha):
    """远端 main 的文件树：{path: (mode, sha)}。"""
    data = json.loads(api('GET', 'repos/%s/git/trees/%s?recursive=1'
                          % (REPO, commit_sha)))
    result = {}
    for e in data.get('tree', []):
        if e.get('type') != 'blob':
            continue
        result[e['path']] = (e.get('mode', '100644'), e['sha'])
    return result


def main():
    branch = git(['branch', '--show-current']).strip() or 'main'
    ref = json.loads(api('GET', 'repos/%s/git/ref/heads/%s' % (REPO, branch)))
    remote_sha = ref['object']['sha']

    local = local_tree()
    remote = remote_tree(remote_sha)

    # 内容级对比：sha 相同即内容相同，直接跳过
    to_add, to_mod, to_del = [], [], []
    for path, (mode, sha) in local.items():
        if path not in remote:
            to_add.append((path, mode, sha))
        elif remote[path][1] != sha:
            to_mod.append((path, mode, sha))
    for path in remote:
        if path not in local:
            to_del.append(path)

    total = len(to_add) + len(to_mod) + len(to_del)
    print('远端 main %s | 本地文件 %d | 需新增 %d / 修改 %d / 删除 %d'
          % (remote_sha[:8], len(local), len(to_add), len(to_mod), len(to_del)))
    if total == 0:
        print('内容完全一致，无需推送。')
        return 0
    if DRY:
        for p, _, _ in (to_add + to_mod)[:15]:
            print('  变更:', p)
        for p in to_del[:10]:
            print('  删除:', p)
        print(' [--dry] 未实际推送。')
        return 0

    base_commit = json.loads(api('GET', 'repos/%s/git/commits/%s' % (REPO, remote_sha)))
    base_tree = base_commit['tree']['sha']

    tree_entries = []
    for path, mode, sha in (to_add + to_mod):
        full = os.path.join(ROOT, path)
        if not os.path.isfile(full):
            print('  跳过（本地文件缺失）:', path)
            continue
        with open(full, 'rb') as f:
            content_b64 = base64.b64encode(f.read()).decode('ascii')
        blob = json.loads(api('POST', 'repos/%s/git/blobs' % REPO, {
            'content': content_b64, 'encoding': 'base64'}))
        tree_entries.append({'path': path, 'mode': mode,
                             'type': 'blob', 'sha': blob['sha']})
    for path in to_del:
        tree_entries.append({'path': path, 'mode': '100644',
                             'type': 'blob', 'sha': None})

    print('创建 tree（基于 %s）…' % base_tree[:8])
    new_tree = json.loads(api('POST', 'repos/%s/git/trees' % REPO, {
        'base_tree': base_tree, 'tree': tree_entries}))

    msg = MSG or git(['log', '-1', '--format=%s']).strip() or 'notes: auto sync via API'
    print('创建 commit：%s' % msg)
    new_commit = json.loads(api('POST', 'repos/%s/git/commits' % REPO, {
        'message': msg, 'tree': new_tree['sha'], 'parents': [remote_sha]}))

    print('更新 refs/heads/%s …' % branch)
    api('PATCH', 'repos/%s/git/refs/heads/%s' % (REPO, branch),
        {'sha': new_commit['sha'], 'force': False})

    print('API 推送完成：新增 %d / 修改 %d / 删除 %d，commit %s。'
          % (len(to_add), len(to_mod), len(to_del), new_commit['sha'][:8]))
    print('Actions 将自动构建部署，约 1-2 分钟后博客更新。')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as e:
        print('API 推送失败：%s: %s' % (type(e).__name__, e), file=sys.stderr)
        sys.exit(1)
