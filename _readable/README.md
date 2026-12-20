# FurWolf · Код с пояснениями / Annotated source

[Архитектура компонентов и зависимости](ARCHITECTURE.md)

Начните с [точки входа](cmd/furwolf/main.go), затем посмотрите [сценарии запуска](cmd/furwolf/main_test.go). [Проверка копий](readable_test.go) показывает, как проект обнаруживает расхождения. Каталог повторяет структуру [основного дерева](../). Начальное подчёркивание исключает его из обычного обхода пакетов Go через `./...`.

Start with the [entry point](cmd/furwolf/main.go), then explore the [CLI tests](cmd/furwolf/main_test.go) and the [mirror check](readable_test.go). Each file has the same relative path as its original. Go skips this directory when expanding `./...` because its name starts with an underscore.
