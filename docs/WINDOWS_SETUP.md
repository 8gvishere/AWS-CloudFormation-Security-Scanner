# Windows 10/11 setup and GitHub guide

## Install prerequisites

Install [Python](https://www.python.org/downloads/windows/) (3.10 or newer), [VS Code](https://code.visualstudio.com/), and [GitHub Desktop](https://desktop.github.com/). During Python installation, enable the option to add the Python launcher or executable to your PATH. Verify with `py --version` in PowerShell.

## Open and run the application

1. Extract the entire ZIP into a folder (for example `Documents\GitHub\aws-cloudformation-security-scanner`). Do not run commands directly inside the compressed ZIP.
2. Open the extracted folder in VS Code (`File → Open Folder`).
3. In the VS Code terminal, type:

```powershell
py -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
.venv\Scripts\python.exe -m pytest -q
.venv\Scripts\python.exe -m scanner serve
```

4. Visit **http://127.0.0.1:8000** in Chrome, Firefox, or Edge. Choose `samples/insecure.yaml`. Click **Run security scan**. Open a new terminal or press **Ctrl+C** to stop the server.
5. To scan directly without the browser:

```powershell
.venv\Scripts\python.exe -m scanner scan samples\insecure.yaml --format json
```

PowerShell execution policies do not affect this version of the commands because no activation script is run. The `start_windows.bat` launcher is also provided.

## Merge with your existing GitHub repository

If you already have the Weeks 1–3 files in `Documents\GitHub\aws-cloudformation-security-scanner`, **do not create a new Git repository**. Use [`UPGRADE_FROM_WEEK_3.md`](UPGRADE_FROM_WEEK_3.md) instead.

## Make this your GitHub repository

1. Sign in to GitHub and create a **private** repository named `aws-cloudformation-security-scanner`. Leave README initialization **off** if you plan to use the extracted ZIP contents as your first commit, so you avoid unnecessary merge conflicts.
2. Open GitHub Desktop → **File → Add local repository**. Select the extracted folder. If offered, choose **create a repository here**.
3. Review tracked changes. Confirm `.venv/`, `.env`, and any AWS credentials are **not included**.
4. Commit using a message like `Initial CloudFormation scanner implementation`.
5. Choose **Publish repository**, select **Keep this code private**, and publish. If you already created the remote repository manually, add it as origin and push via GitHub Desktop or `git remote add origin <remote-url>`.
6. Verify the repository displays `scanner/`, `tests/`, `docs/`, `evaluation/`, and `.github/workflows/tests.yml`.

GitHub Actions will run the tests after the push. An academic supervisor can be invited through **Settings → Collaborators** using their confirmed GitHub account.

## Troubleshooting

| Problem | Try |
|---|---|
| `py` not recognized | Use `python` instead; verify Python is installed and on PATH |
| `No module named scanner` | Run commands from the repository root; install with `pip install -e .` |
| `No module named fastapi` | Install the project dependencies in `.venv` |
| Port 8000 in use | Run `python -m scanner serve --port 8001`, then visit `http://127.0.0.1:8001` |
| `pip` network error | Check connectivity, then retry installing dependencies |
| GitHub includes `.venv` | Remove it from Git tracking; `.gitignore` excludes it only before initial tracking |
| Sample is flagged insecure | Correct: it is intentionally insecure and **must not** be deployed |

## Daily development workflow

Edit a rule, write or update tests, run `python -m pytest`, commit locally, then push. Retain commit history and test outputs as evidence of your development process. Document independent changes and discuss the permitted use of AI-generated starting code with your supervisor.
