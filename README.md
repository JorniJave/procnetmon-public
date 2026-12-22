# ProcNetMon

[Русский](#русский) · [English](#english)

## Русский

Публичная версия ProcNetMon показывает TCP- и UDP-сокеты выбранного процесса в Windows. В таблице видны локальный и удалённый адреса, состояние соединения и название службы.

1. Установите [Python 3.10 или новее](https://www.python.org/downloads/windows/) с компонентом Tcl/Tk.
2. Скачайте [ZIP с исходниками](https://github.com/JorniJave/procnetmon-public/archive/refs/heads/main.zip) и распакуйте его.
3. Откройте терминал в распакованной папке и выполните `py -3 -m procnetmon`.
4. Выберите процесс по имени или PID. Кнопка **Обновить** перечитывает список процессов, а автообновление обновляет таблицу сокетов раз в секунду.

Для установки в Python выполните в этой же папке `py -3 -m pip install .`. После установки окно можно открыть командой `procnetmon` из каталога Scripts в PATH. Программа не требует сторонних библиотек при запуске. [Официальный сайт](https://procnetmon.xyz/) · [Сообщить об ошибке](https://github.com/JorniJave/procnetmon-public/issues/new)

## English

The public edition of ProcNetMon shows TCP and UDP sockets for a selected Windows process. The table shows local and remote addresses, connection state, and the service name.

1. Install [Python 3.10 or later](https://www.python.org/downloads/windows/) with Tcl/Tk.
2. Download and extract the [source ZIP](https://github.com/JorniJave/procnetmon-public/archive/refs/heads/main.zip).
3. Open a terminal in the extracted folder and run `py -3 -m procnetmon`.
4. Select a process by name or PID. **Refresh** reloads the process list. Auto refresh updates the socket table once per second.

To install, run `py -3 -m pip install .` in the same folder. Run `procnetmon` once the Python Scripts directory is on PATH. The app has no third-party runtime dependencies. [Official website](https://procnetmon.xyz/) · [Report a bug](https://github.com/JorniJave/procnetmon-public/issues/new)
