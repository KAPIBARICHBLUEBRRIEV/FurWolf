"use strict";
// RU: Ищем элемент по фиксированному ID, независимо от данных страницы.
// EN: Resolve a fixed UI identifier independently of page data.
function byId(id) { return document.getElementById(id); }
const results = byId("results");
const statusLine = byId("status");
const query = byId("query");
let pending;
let generation = 0;

// RU: Создаём только текстовые узлы для недоверенных значений.
// EN: Create text nodes only for untrusted values.
function line(parent, tag, value) {
    const node = document.createElement(tag);
    node.textContent = value;
    parent.append(node);
    return node;
}

// RU: Сбрасываем разрешение после каждой попытки или смены действия.
// EN: Reset consent after each attempt or action change.
function reset() {
    pending = null;
    byId("rights").checked = false;
    byId("accept").disabled = true;
    byId("confirm").hidden = true;
    byId("target").textContent = "";
}

// RU: Получаем адрес только по действию пользователя. Исключаем служебные и приватные вкладки.
// EN: Get the address only on a user action. Exclude internal and private tabs.
async function current() {
    const [tab] = await browser.tabs.query({active:true, currentWindow:true});
    if (!tab || tab.incognito || !tab.url) throw Error();
    const url = new URL(tab.url);
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) throw Error();
    return {id:tab.id, value:tab.url, origin:url.origin, secure:url.protocol==="https:" && !/[?#]/.test(tab.url)};
}

// RU: Различаем отсутствие программы и отказ самой операции.
// EN: Distinguish host unavailability from an operation rejected by the host.
async function ask(message) {
    try {
        const response = await browser.runtime.sendMessage(message);
        if (response) return response;
    } catch {
        // RU: Не выводим внутренние пути. EN: Do not expose internal paths.
    }
    return {error:"Нет связи с FurWolf. Проверьте регистрацию локальной программы."};
}

// RU: Открываем конкретный ID и разделяем целостность, доверие и антивирусную проверку.
// EN: Open one exact ID and distinguish integrity, publisher trust and antivirus checks.
function card(row) {
    const article = document.createElement("article");
    line(article, "h2", row.source);
    line(article, "small", new Date(row.capturedAtUTC).toLocaleString("ru-RU"));
    const details = document.createElement("details");
    line(details, "summary", row.available ? "Хеш совпал · Сведения" : "Копия недоступна");
    line(details, "p", "SHA-256 · " + row.objectHash);
    line(details, "p", "ID · " + row.id);
    line(details, "p", "Подпись издателя и антивирус в расширении не проверяются.");
    article.append(details);
    if (row.available && row.size <= 2097152) {
        const button = line(article, "button", "Открыть текст");
        const view = document.createElement("div");
        article.append(view);
        // RU: Закрытие удаляет текст, повторное открытие заново проверяет объект.
        // EN: Closing discards text. Reopening verifies the object again.
        button.onclick = async function preview() {
            if (view.childElementCount) {
                view.replaceChildren();
                button.textContent = "Открыть текст";
                return;
            }
            button.disabled = true;
            const response = await ask({op:"open", value:row.id});
            line(view, "pre", response.error || response.text);
            button.disabled = false;
            button.textContent = "Закрыть";
        };
    } else if (row.available) line(article, "p", "Лимит просмотра — 2 МиБ.");
    results.append(article);
}

// RU: После новой команды игнорируем запоздалые результаты предыдущего запроса.
// EN: Discard late responses after a newer command.
async function run(message) {
    const ticket = ++generation;
    reset();
    results.replaceChildren();
    statusLine.textContent = message.op==="save" ? "Загружаем страницу…" : "Ищем в архиве…";
    const response = await ask(message);
    if (ticket !== generation) return;
    if (response.error) { statusLine.textContent = response.error; return; }
    const rows = response.rows || [];
    statusLine.textContent = message.op==="save" ? (response.unchanged ? "Изменений нет" : "Снимок сохранён")
        : response.more ? "Показаны 20 последних версий" : "Найдено версий — " + rows.length;
    rows.forEach(card);
}

// RU: Точный адрес ищем локально, не открывая сайт.
// EN: Look up exact URLs locally without navigating to the site.
byId("form").onsubmit = function search(event) {
    event.preventDefault();
    const value = query.value.trim();
    if (value) run({op:/^https?:\/\//i.test(value) ? "history" : "search", value});
};

// RU: Только нажатие запрашивает историю активного адреса.
// EN: Request active address history only on click.
byId("history").onclick = async function history() {
    reset();
    try { const tab = await current(); query.value = tab.value; await run({op:"history", value:tab.value}); }
    catch { statusLine.textContent = "Выберите обычную веб-страницу."; }
};

// RU: До подтверждения адрес остаётся внутри расширения.
// EN: Keep the URL inside the extension until confirmation.
byId("save").onclick = async function prepare() {
    reset();
    ++generation;
    results.replaceChildren();
    try {
        const tab = await current();
        if (!tab.secure) throw Error();
        pending = tab;
        byId("target").textContent = tab.value;
        byId("confirm").hidden = false;
        statusLine.textContent = "";
    } catch { statusLine.textContent = "Нужна публичная HTTPS-страница без параметров и фрагмента."; }
};

// RU: Подтверждение относится к одной странице. EN: Consent covers a single page.
byId("rights").onchange = function consent() { byId("accept").disabled = !this.checked; };
byId("cancel").onclick = reset;

// RU: Повторно сверяем вкладку и URL непосредственно перед передачей.
// EN: Recheck the tab and URL immediately before transmission.
byId("accept").onclick = async function save() {
    const selected = pending;
    if (!selected || !byId("rights").checked) return;
    byId("accept").disabled = true;
    try {
        const tab = await current();
        if (pending !== selected || !byId("rights").checked || selected.id !== tab.id || selected.value !== tab.value) throw Error();
        await run({op:"save", value:tab.value, origin:tab.origin, consent:true});
    } catch { reset(); statusLine.textContent = "Адрес изменился. Подтвердите заново."; }
};

// RU: Страница контекстного меню получает фразу ровно один раз.
// EN: The context-menu page consumes its selection exactly once.
async function selection() {
    byId("actions").hidden = true;
    const response = await ask({op:"selection", value:location.hash.slice(1)});
    if (!response.value) { statusLine.textContent = "Выделите текст повторно."; return; }
    query.value = response.value;
    await run({op:"search", value:response.value});
}
if (location.hash) selection();
