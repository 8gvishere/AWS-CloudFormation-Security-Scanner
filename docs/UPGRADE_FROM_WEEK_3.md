# Add the complete prototype to your existing Weeks 1–3 Git repository

You already have a clone at `Documents\GitHub\aws-cloudformation-security-scanner`.
**Do not run `git init`, clone again, or copy over/remove the hidden `.git` folder.**

## 1. Save your existing progress

Open Git Bash in the existing repository:

```bash
cd ~/Documents/GitHub/aws-cloudformation-security-scanner
git status
```

If you have unfinished local changes, save or commit them first. For added protection,
make a normal Windows Explorer copy of the repository **outside** your `GitHub` folder
before replacing any files. Keep personal notes and independently authored code.

## 2. Extract and merge the ZIP through File Explorer

1. Download the ZIP from ChatGPT and choose **Extract All**.
2. Open the **inner** `aws-cloudformation-security-scanner` folder in the extracted ZIP.
3. In Git Bash, run `explorer .` to open your existing repository folder.
4. Copy the *contents* of the extracted inner folder, including `scanner`, `samples`,
   `tests`, `evaluation`, `docs`, `.github`, `pyproject.toml`, `requirements.txt`,
   `start_windows.bat`, etc., into your existing repository directory. **Do not place
   an extra nested project folder there.**
5. If asked to replace a file you have already edited, **compare the two versions** first.
   Do not blindly overwrite your old `scanner` implementation, `README.md`, or study notes.
6. Leave `.git` untouched. Existing samples like `samples/02_insecure_ssh.yaml`
   remain valid; new samples use `samples/insecure.yaml` and `samples/secure.yaml`.

## 3. Create/install the virtual environment (Git Bash on Windows)

```bash
cd ~/Documents/GitHub/aws-cloudformation-security-scanner
py -m venv .venv
./.venv/Scripts/python.exe -m pip install -e '.[dev]'
./.venv/Scripts/python.exe -m pytest -q
./.venv/Scripts/python.exe -m scanner scan samples/insecure.yaml
./.venv/Scripts/python.exe -m scanner serve
```

If `py` is not recognized, use `python -m venv .venv`. After the server starts,
open http://127.0.0.1:8000 in your browser. Use `Ctrl+C` to stop it.
The old command `python -m scanner samples/02_insecure_ssh.yaml --json` is also
supported for convenience.

## 4. Review and push the merged files

```bash
git status
git add scanner samples tests evaluation docs .github pyproject.toml requirements.txt requirements-tested.txt README.md SECURITY.md .gitignore start_windows.bat
git diff --cached --stat
git commit -m 'Add local scanner dashboard and expanded security rules'
git push origin main
```

Only commit files you intend to publish. Do not include `.venv/`, `.env`, private keys,
or AWS access credentials. GitHub may ask you to authenticate.

## 5. Reproduce the evaluation

```bash
./.venv/Scripts/python.exe -m evaluation.run_evaluation
```

The 72 included fixtures are *constructed from the rules*. They are not independent
validation and their match rate is not evidence of real-world malware/cloud vulnerability
accuracy. Add independent test material and compare matched checks with CloudFormation
Guard before writing final thesis conclusions. The original task statement is a draft:
obtain supervisor approval of the scope and disclose AI-generated starting code.
