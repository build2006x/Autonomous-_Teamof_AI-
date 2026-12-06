"""GitHub API integration: token verification, repo browsing, code reading, branch & PR creation."""

import base64
from typing import Any, Dict, List, Optional
import httpx

GITHUB_API_BASE = "https://api.github.com"


def _headers(token: str) -> Dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "WAR-ROOM-Agent/1.0",
    }


async def validate_github_token(token: str) -> Dict[str, Any]:
    """Validate a GitHub Personal Access Token and return user metadata."""
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.get(f"{GITHUB_API_BASE}/user", headers=_headers(token))
        if resp.status_code == 401:
            raise ValueError("Invalid GitHub token. Please check your Personal Access Token.")
        if resp.status_code != 200:
            raise ValueError(f"GitHub API error ({resp.status_code}): {resp.text[:200]}")
        data = resp.json()
        return {
            "username": data.get("login"),
            "name": data.get("name") or data.get("login"),
            "avatar_url": data.get("avatar_url"),
            "html_url": data.get("html_url"),
        }


async def list_repositories(token: str) -> List[Dict[str, Any]]:
    """List repositories accessible by the connected GitHub token."""
    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.get(
            f"{GITHUB_API_BASE}/user/repos",
            headers=_headers(token),
            params={"per_page": 100, "sort": "updated", "affiliation": "owner,collaborator,organization_member"},
        )
        if resp.status_code != 200:
            raise ValueError(f"Failed to list repositories ({resp.status_code}): {resp.text[:200]}")
        repos = resp.json()
        return [
            {
                "id": r["id"],
                "full_name": r["full_name"],
                "name": r["name"],
                "private": r["private"],
                "default_branch": r.get("default_branch", "main"),
                "language": r.get("language"),
                "description": r.get("description"),
                "updated_at": r.get("updated_at"),
                "html_url": r.get("html_url"),
            }
            for r in repos
        ]


async def get_repo_tree(
    token: str, repo_full_name: str, branch: str = "main"
) -> List[Dict[str, Any]]:
    """Fetch recursive file tree for the selected repository."""
    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.get(
            f"{GITHUB_API_BASE}/repos/{repo_full_name}/git/trees/{branch}",
            headers=_headers(token),
            params={"recursive": "1"},
        )
        if resp.status_code != 200:
            raise ValueError(
                f"Failed to read repository tree for {repo_full_name}@{branch} ({resp.status_code})"
            )
        tree = resp.json().get("tree", [])
        return [
            {
                "path": item["path"],
                "type": item["type"],
                "size": item.get("size", 0),
                "sha": item.get("sha"),
            }
            for item in tree
            if item["type"] == "blob"
        ][:400]


async def get_file_content(
    token: str, repo_full_name: str, file_path: str, ref: Optional[str] = None
) -> Dict[str, Any]:
    """Read a specific file's text content from the repository."""
    params = {"ref": ref} if ref else {}
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.get(
            f"{GITHUB_API_BASE}/repos/{repo_full_name}/contents/{file_path}",
            headers=_headers(token),
            params=params,
        )
        if resp.status_code != 200:
            raise ValueError(
                f"Could not read file '{file_path}' ({resp.status_code}): {resp.text[:160]}"
            )
        data = resp.json()
        raw_content = data.get("content", "")
        encoding = data.get("encoding", "base64")
        if encoding == "base64":
            decoded = base64.b64decode(raw_content).decode("utf-8", errors="replace")
        else:
            decoded = raw_content
        return {
            "path": data.get("path", file_path),
            "sha": data.get("sha"),
            "size": data.get("size", len(decoded)),
            "content": decoded,
            "html_url": data.get("html_url"),
        }


async def collect_relevant_code(
    token: str,
    repo_full_name: str,
    branch: str,
    hint_filenames: List[str],
    max_files: int = 5,
) -> List[Dict[str, Any]]:
    """Read repository files matching Sentry stacktrace hints or common entrypoints."""
    try:
        tree = await get_repo_tree(token, repo_full_name, branch)
    except Exception:
        return []

    all_paths = [item["path"] for item in tree]
    selected: List[str] = []

    # 1. Match filenames mentioned in Sentry stacktrace
    for hint in hint_filenames:
        clean_hint = hint.lstrip("./")
        for path in all_paths:
            if path == clean_hint or path.endswith(f"/{clean_hint}") or path.endswith(clean_hint):
                if path not in selected:
                    selected.append(path)
                    break

    # 2. Fallback to common application entrypoints if not enough matched
    priority_names = (
        "main.py",
        "app.py",
        "server.py",
        "index.ts",
        "index.js",
        "server.ts",
        "server.js",
        "app.ts",
        "app.js",
        "package.json",
        "requirements.txt",
    )
    if len(selected) < max_files:
        for path in all_paths:
            if any(path.endswith(name) for name in priority_names) and path not in selected:
                selected.append(path)
                if len(selected) >= max_files:
                    break

    # 3. If still empty, pick the first few code files
    code_exts = (".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rb", ".java")
    if not selected:
        for path in all_paths:
            if path.endswith(code_exts):
                selected.append(path)
                if len(selected) >= max_files:
                    break

    results: List[Dict[str, Any]] = []
    for path in selected[:max_files]:
        try:
            file_data = await get_file_content(token, repo_full_name, path, ref=branch)
            results.append(
                {
                    "path": file_data["path"],
                    "sha": file_data["sha"],
                    "content": file_data["content"][:100000],
                }
            )
        except Exception:
            continue
    return results


async def create_fix_branch_and_pr(
    token: str,
    repo_full_name: str,
    base_branch: str,
    new_branch: str,
    file_path: str,
    new_content: str,
    commit_message: str,
    pr_title: str,
    pr_body: str,
) -> Dict[str, Any]:
    """Ensure the persistent recovery branch exists, commit the approved patch, and open or update the PR."""
    if new_branch == base_branch:
        raise ValueError("Refusing to push directly to the base/main branch.")

    async with httpx.AsyncClient(timeout=20.0) as client:
        hdrs = _headers(token)

        # 1. Check if the persistent recovery branch already exists; create it once if not
        existing_ref = await client.get(
            f"{GITHUB_API_BASE}/repos/{repo_full_name}/git/ref/heads/{new_branch}",
            headers=hdrs,
        )
        branch_created = False
        if existing_ref.status_code != 200:
            ref_resp = await client.get(
                f"{GITHUB_API_BASE}/repos/{repo_full_name}/git/ref/heads/{base_branch}",
                headers=hdrs,
            )
            if ref_resp.status_code != 200:
                raise ValueError(
                    f"Could not find base branch '{base_branch}' ({ref_resp.status_code}): {ref_resp.text[:200]}"
                )
            base_sha = ref_resp.json()["object"]["sha"]

            create_ref_resp = await client.post(
                f"{GITHUB_API_BASE}/repos/{repo_full_name}/git/refs",
                headers=hdrs,
                json={"ref": f"refs/heads/{new_branch}", "sha": base_sha},
            )
            if create_ref_resp.status_code not in (200, 201):
                raise ValueError(
                    f"Failed to create branch '{new_branch}' ({create_ref_resp.status_code}): {create_ref_resp.text[:200]}"
                )
            branch_created = True

        # 2. Check if file exists on the recovery branch to obtain its latest SHA
        existing_sha: Optional[str] = None
        file_resp = await client.get(
            f"{GITHUB_API_BASE}/repos/{repo_full_name}/contents/{file_path}",
            headers=hdrs,
            params={"ref": new_branch},
        )
        if file_resp.status_code == 200:
            existing_sha = file_resp.json().get("sha")

        # 3. Commit approved patch to the persistent recovery branch (never directly to main)
        encoded = base64.b64encode(new_content.encode("utf-8")).decode("ascii")
        put_payload: Dict[str, Any] = {
            "message": commit_message,
            "content": encoded,
            "branch": new_branch,
        }
        if existing_sha:
            put_payload["sha"] = existing_sha

        commit_resp = await client.put(
            f"{GITHUB_API_BASE}/repos/{repo_full_name}/contents/{file_path}",
            headers=hdrs,
            json=put_payload,
        )
        if commit_resp.status_code not in (200, 201):
            raise ValueError(
                f"Failed to commit patch to '{file_path}' ({commit_resp.status_code}): {commit_resp.text[:200]}"
            )

        # 4. Check if an open Pull Request already exists for this recovery branch; update it or open a new one
        owner = repo_full_name.split("/", 1)[0]
        existing_prs_resp = await client.get(
            f"{GITHUB_API_BASE}/repos/{repo_full_name}/pulls",
            headers=hdrs,
            params={"head": f"{owner}:{new_branch}", "base": base_branch, "state": "open"},
        )
        existing_prs = existing_prs_resp.json() if existing_prs_resp.status_code == 200 else []

        if isinstance(existing_prs, list) and len(existing_prs) > 0:
            open_pr = existing_prs[0]
            pr_number = open_pr["number"]
            prev_body = open_pr.get("body") or ""
            updated_body = f"{prev_body}\n\n---\n\n{pr_body}".strip() if prev_body else pr_body
            patch_resp = await client.patch(
                f"{GITHUB_API_BASE}/repos/{repo_full_name}/pulls/{pr_number}",
                headers=hdrs,
                json={"title": pr_title, "body": updated_body},
            )
            if patch_resp.status_code not in (200, 201):
                raise ValueError(
                    f"Committed to '{new_branch}', but failed to update PR #{pr_number} ({patch_resp.status_code})"
                )
            pr_data = patch_resp.json()
            return {
                "branch": new_branch,
                "branch_created": branch_created,
                "pr_updated": True,
                "pr_number": pr_data.get("number", pr_number),
                "pr_url": pr_data.get("html_url", open_pr.get("html_url")),
                "state": pr_data.get("state", "open"),
            }

        pr_resp = await client.post(
            f"{GITHUB_API_BASE}/repos/{repo_full_name}/pulls",
            headers=hdrs,
            json={
                "title": pr_title,
                "head": new_branch,
                "base": base_branch,
                "body": pr_body,
            },
        )
        if pr_resp.status_code not in (200, 201):
            raise ValueError(
                f"Patch committed to '{new_branch}', but failed to open PR ({pr_resp.status_code}): {pr_resp.text[:200]}"
            )

        pr_data = pr_resp.json()
        return {
            "branch": new_branch,
            "branch_created": branch_created,
            "pr_updated": False,
            "pr_number": pr_data.get("number"),
            "pr_url": pr_data.get("html_url"),
            "state": pr_data.get("state", "open"),
        }
