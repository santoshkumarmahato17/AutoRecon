# Installation guide

## Windows clean install

Prerequisites:

- Python 3.12
- Node.js 22 or another supported Node version for the dashboard frontend
- PowerShell

From the repository root:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip setuptools wheel
.\.venv\Scripts\python.exe -m pip install -e ".[dashboard]"
.\.venv\Scripts\autorecon.exe --version
.\.venv\Scripts\autorecon.exe config validate
```

For the dashboard:

```powershell
npm.cmd --prefix dashboard ci
npm.cmd --prefix dashboard run build
```

Initialize a disposable database:

```powershell
.\.venv\Scripts\autorecon.exe db migrate --scope-db .\autorecon.sqlite3
.\.venv\Scripts\autorecon.exe db verify --scope-db .\autorecon.sqlite3
```

Start the API and frontend:

```powershell
.\.venv\Scripts\python.exe -m autorecon.dashboard_api --database "$PWD\autorecon.sqlite3" --frontend-origin http://127.0.0.1:4173
npm.cmd --prefix dashboard run preview
```

Open `http://127.0.0.1:4173`.

## Package installation test

```powershell
py -3.12 -m venv .package-test
.\.package-test\Scripts\python.exe -m pip install --upgrade pip
.\.package-test\Scripts\python.exe -m pip install .\dist\autorecon-1.0.0rc1-py3-none-any.whl
.\.package-test\Scripts\autorecon.exe --version
.\.package-test\Scripts\autorecon.exe config validate
```

Use the exact wheel filename and normalized PEP 440 version present in `dist`.
