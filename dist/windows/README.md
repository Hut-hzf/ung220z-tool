# Windows 使用说明

## 方式一：直接运行（推荐，无需打包）

双击 `run.bat`。它会检查 Python 并运行 `ung220z.py`，结束后暂停显示结果。

要求：安装 Python 3.8+，安装时勾选 **Add Python to PATH**。

## 方式二：打包成 exe

双击 `build_exe.bat`，脚本会：

1. 创建 `.venv` 虚拟环境
2. 安装 PyInstaller 与 cryptography
3. 打包成单文件 `dist\ung220z.exe`

产物在 `dist\ung220z.exe`，可拷到任何没装 Python 的 Windows 机器上运行。

> ⚠ 必须在 **Windows 上**打包。PyInstaller 不支持跨平台编译，Linux/macOS 上打不出 Windows exe。
> 首次运行 exe 会被 SmartScreen 拦一下（未签名），点「更多信息 → 仍要运行」。

## 常见问题

| 现象 | 原因 |
|---|---|
| `'python' 不是内部或外部命令` | 未勾选 Add to PATH，重装 Python 时勾上 |
| 双击后窗口一闪而过 | 用 `run.bat` 而不是直接双击 `.py` |
| exe 被杀毒软件拦截 | PyInstaller 单文件会自解压，属常见误报，可加白名单 |
| 中文乱码 | `run.bat` 已 `chcp 65001`；若仍乱码，把终端字体改为 UTF-8 |

## 附：在 Arch Linux 上交叉构建 exe（wine 方案）

如果手上只有 Linux（例如 LainOS / Arch），可以在 wine 里跑 Windows 版 Python 来打包：

```bash
sudo pacman -S --needed wine winetricks

# 准备 Windows 版 Python（选择 3.11 embed 或安装版）
mkdir -p ~/wine-py && cd ~/wine-py
curl -LO https://www.python.org/ftp/python/3.11.9/python-3.11.9-amd64.exe
wine python-3.11.9-amd64.exe /quiet InstallAllUsers=0 PrependPath=1

# 在 wine 的 Python 里装 PyInstaller
wine ~/.wine/drive_c/users/$USER/AppData/Local/Programs/Python/Python311/python.exe -m pip install pyinstaller cryptography

# 打包
cd /path/to/ung220z-tool
wine ~/.wine/drive_c/users/$USER/AppData/Local/Programs/Python/Python311/python.exe -m PyInstaller --onefile --name ung220z ^
     --collect-submodules ontkit ung220z.py
```

注意事项：

- 体积大（wine 约 700MB）、耗时长，且 wine 下的 PyInstaller 偶有兼容问题
- **不如直接在 Windows 上双击 `build_exe.bat` 稳妥**
- 产物同样在 `dist/ung220z.exe`

## 关于换行符

`run.bat` / `build_exe.bat` 必须是 **CRLF**（Windows 批处理）换行；
仓库根目录的 `.gitattributes` 已固定 `*.bat text eol=crlf`。如果从网页复制粘贴导致变成 LF，
`cmd.exe` 可能把 `if ( ... )` 括号块解析错乱（issue #86）。
