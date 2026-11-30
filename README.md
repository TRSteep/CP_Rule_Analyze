# CP Rule Analyze — v9.1.2

В репозитории находятся исходники. Для запуска из Git подготовьте Python 3.13 и зависимости по разделу [«Запуск исходников»](WORKING_PRINCIPLE_RU.md#запуск-исходников-из-git). Portable-комплект распространяется отдельно и содержит Python и библиотеки для Windows x64.

Команды COLLECT.cmd и REPORT.cmd ниже предназначены для подготовленного portable-комплекта и выполняются в PowerShell из его папки.

## 1. Настроить SMS и учётные записи

Если settings.json отсутствует, скопируйте settings.example.json под этим именем. Откройте settings.json и замените значения:

| Поле | Что указать |
|---|---|
| ssh.host | IP SMS / Management Server, не firewall-ноды |
| ssh.username | УЗ для подключения по SSH |
| ssh.password | Пароль SSH-УЗ |
| api.username | УЗ для mgmt_cli login |
| api.password | Пароль API-УЗ |

Пустой пароль "" или отсутствующее поле — запрос при запуске с указанием нужной УЗ. Сохранённые пароли находятся в файле открытым текстом; не передавайте settings.json вместе с результатами.

Для обычного SMS оставьте api.management = "127.0.0.1" и shell.mgmt_cli = "mgmt_cli". Остальные параметры меняйте при необходимости.

## 2. Собрать данные на JUMP

~~~powershell
.\COLLECT.cmd
~~~

При первом подключении проверьте fingerprint SMS и подтвердите yes. Дождитесь результата: после Snapshot: будет путь к папке снимка; Complete: True означает полный сбор, False — ошибки в manifest.json.

## 3. Собрать XLSX на рабочем компьютере

Перенесите весь снимок и комплект на рабочий компьютер. В командах ниже замените D:\CP\snapshot-... фактическим путём к папке Snapshot. Повторное подключение к SMS для формирования XLSX не требуется.

Обычный отчёт:

~~~powershell
.\REPORT.cmd --snapshot "D:\CP\snapshot-..."
~~~

Если снимок INCOMPLETE / Complete: False:

~~~powershell
.\REPORT.cmd --snapshot "D:\CP\snapshot-..." --allow-incomplete
~~~

До 10 000 правил в одном XLSX, в том числе из неполного снимка:

~~~powershell
.\REPORT.cmd --snapshot "D:\CP\snapshot-..." --allow-incomplete --rows-per-file 10000
~~~

По умолчанию — 5000 правил на файл. С лимитом 10000 получится один файл, если общее количество правил не превышает 10000; иначе будут следующие части. Неполный снимок остаётся помеченным INCOMPLETE.

В Number вложенные правила имеют номера вида 12.3 и 12.3.2. Для обновления нумерации достаточно заново собрать XLSX из прежнего Snapshot, без новой выгрузки с SMS.

Готовые файлы: result\report-...\rules_001.xlsx, rules_002.xlsx и далее.

Принцип работы и дополнительные настройки: [WORKING_PRINCIPLE_RU.md](WORKING_PRINCIPLE_RU.md).
