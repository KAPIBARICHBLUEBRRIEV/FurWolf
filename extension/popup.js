"use strict";
// RU: Ищем элемент по фиксированному ID, независимо от данных страницы.
// EN: Resolve a fixed UI identifier independently of page data.
function byId(id) { return document.getElementById(id); }
const results = byId("results");
const statusLine = byId("status");
const query = byId("query");
let pending;
let generation = 0;
let mode = "local";
let connection;

// RU: Завершаем сессию вместе с её очередью и временными текстами.
// EN: Discard queued requests and temporary texts with their session.
function disconnect() {
    if (!connection) return;
    const old = connection;
    connection = null;
    old.port.disconnect();
    old.fail();
}

// RU: Один процесс обслуживает поиск и последующие чтения в порядке поступления.
// EN: One process handles the search and subsequent previews in FIFO order.
function networkRequest(message) {
    try {
        if (message.op === "network") {
            disconnect();
            const port = browser.runtime.connectNative("furwolf.archive");
            const queue = [];
            // RU: Ошибка соединения завершает все ожидающие запросы именно этой панели.
            // EN: A disconnect resolves only this panel's outstanding calls.
            function fail() {
                if (connection?.port === port) connection = null;
                while (queue.length) queue.shift()({error:"Связь потеряна. Повторите поиск."});
            }
            // RU: Ответ получает только первый ожидающий запрос. EN: Deliver to the first pending request.
            port.onMessage.addListener(function receive(response) { queue.shift()?.(response); });
            port.onDisconnect.addListener(fail);
            connection = {port, queue, fail};
        }
        if (!connection) throw Error();
        // RU: Регистрируем ожидание до передачи сообщения. EN: Enqueue before sending.
        return new Promise(function send(resolve) {
            connection.queue.push(resolve);
            try { connection.port.postMessage(message); }
            catch { disconnect(); }
        });
    } catch { return {error:"Проверьте регистрацию программы FurWolf."}; }
}

// RU: Объясняем получателя данных до нажатия кнопки поиска.
// EN: Explain who receives the query before submission.
function describe() {
    const link = /^https?:\/\//i.test(query.value.trim());
    const network = mode === "network";
    byId("options").hidden = !network;
    byId("inside").hidden = !network || !link;
    byId("actions").hidden = mode !== "local" || Boolean(location.hash);
    byId("submit").textContent = mode === "internet" && link ? "Открыть" : "Найти";
    byId("notice").hidden = mode === "local";
    let note = "Поиск по всем подпискам и местному архиву. Запрос остаётся здесь.";
    if (byId("remote").checked) note = link && byId("deep").checked
        ? "Индексаторы получат адрес. Фраза останется на компьютере."
        : "Выбранные в настройках индексаторы получат запрос целиком.";
    if (link && byId("deep").checked) note += " Узлы увидят хеши запрошенных копий.";
    if (byId("demo").checked) note = "Отдельный тестовый узел на этом компьютере. Ваш архив не используется.";
    if (mode === "internet") note = link ? "Сайт откроется в новой вкладке." : "Запрос будет отправлен DuckDuckGo.";
    byId("notice").textContent = note;
}

// RU: При смене источника удаляем старый запрос и разрешения на его передачу.
// EN: Discard prior input and permissions when changing search destinations.
function switchMode(event) {
    const next = event.currentTarget.id;
    if (next === mode) return;
    ++generation;
    disconnect();
    reset();
    mode = next;
    for (const name of ["local","network","internet"]) byId(name).setAttribute("aria-pressed", String(mode === name));
    byId("scope").textContent = {local:"Локальный архив", network:"Подписанные каталоги", internet:"Интернет"}[mode];
    query.value = byId("phrase").value = "";
    byId("remote").checked = byId("deep").checked = byId("demo").checked = false;
    results.replaceChildren();
    statusLine.textContent = "";
    describe();
    query.focus();
}
for (const name of ["local","network","internet"]) byId(name).onclick = switchMode;
// RU: При изменении запроса или адресатов повторно запрашиваем согласие на отправку.
// EN: Require fresh consent after changing the query or its recipients.
byId("form").oninput = function changed(event) {
    if (event.target !== byId("remote")) byId("remote").checked = false;
    describe();
};
// RU: Демо заполняет поля без автоматической отправки. EN: Prefill the demo without submission.
byId("example").onclick = function example() {
    query.value = "https://archive.example/lighthouse";
    byId("phrase").value = "зелёный огонь";
    byId("deep").checked = byId("demo").checked = true;
    byId("remote").checked = false;
    describe();
};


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
function card(row, source) {
    const article = document.createElement("article");
    line(article, "h2", row.source);
    line(article, "small", new Date(row.capturedAtUTC).toLocaleString("ru-RU"));
    const signers = Object.entries(source?.signers || {});
    if (source) {
        const origin = [source.local && "Местная копия", signers.length && "Доверенных издателей · " + signers.length,
            source.checked && "Полный текст проверен по хешу"].filter(Boolean);
        line(article, "p", origin.join(" · ")).className = "origin";
    }
    const details = document.createElement("details");
    line(details, "summary", row.available ? "Хеш совпал · Сведения" : "Только описание · Сведения");
    line(details, "p", "SHA-256 · " + row.objectHash);
    line(details, "p", "ID · " + row.id);
    for (const [publisher, observer] of signers) {
        line(details, "p", "Издатель · " + publisher);
        line(details, "p", "Наблюдатель · " + observer);
    }
    line(details, "p", signers.length ? "Обе подписи проверены при поиске. Антивирус отключён." : "Нет подтверждения издателя. Антивирус отключён.");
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
            const response = source ? await networkRequest({op:"preview",value:row.id}) : await ask({op:"open", value:row.id});
            line(view, "pre", response.error || response.text);
            button.disabled = false;
            button.textContent = "Закрыть";
        };
    } else if (row.available) line(article, "p", "Лимит просмотра — 2 МиБ.");
    if (source && !row.available && /^https?:\/\//i.test(row.source)) {
        const prepare = line(article, "button", "Искать полные версии");
        // RU: Подставляем адрес без передачи узлам. EN: Stage the address without contacting peers.
        prepare.onclick = function stage() {
            query.value = row.source;
            byId("phrase").value = "";
            byId("remote").checked = false;
            byId("deep").checked = true;
            describe();
            query.focus();
        };
    }
    results.append(article);
}

// RU: После новой команды игнорируем запоздалые результаты предыдущего запроса.
// EN: Discard late responses after a newer command.
async function run(message) {
    const ticket = ++generation;
    reset();
    results.replaceChildren();
    statusLine.textContent = message.op==="save" ? "Загружаем страницу…" : "Ищем в архиве…";
    const response = message.op === "network" ? await networkRequest(message) : await ask(message);
    if (ticket !== generation) return;
    if (response.error) { statusLine.textContent = response.error; return; }
    const rows = response.rows || [];
    statusLine.textContent = message.op==="save" ? (response.unchanged ? "Изменений нет" : "Снимок сохранён")
        : response.more ? "Показаны 20 последних версий" : "Найдено версий — " + rows.length;
    if (message.demo) statusLine.textContent = "Демо · " + statusLine.textContent;
    if (response.incomplete) statusLine.textContent += " · Неполная выдача";
    if (response.unavailable) statusLine.textContent += " · Недоступно узлов — " + response.unavailable;
    if (response.unchecked) statusLine.textContent += " · Не проверено версий — " + response.unchecked;
    for (const row of rows) card(row, response.sources?.[row.id]);
}

// RU: Явно выбираем один маршрут. Нулевая выдача не включает интернет.
// EN: Select exactly one route. Empty results never trigger internet fallback.
byId("form").onsubmit = async function search(event) {
    event.preventDefault();
    const value = query.value.trim();
    if (!value) return;
    const link = /^https?:\/\//i.test(value);
    if (mode === "internet") {
        try {
            const url = link ? new URL(value) : new URL("https://duckduckgo.com/");
            if (url.username || url.password || !["http:", "https:"].includes(url.protocol)) throw Error();
            if (!link) url.searchParams.set("q", value);
            await browser.tabs.create({url:url.href});
        } catch { statusLine.textContent = "Не удалось открыть адрес."; }
        return;
    }
    if (mode === "network") {
        const message = {op:"network", value, phrase:link ? byId("phrase").value.trim() : "",
            deep:link && byId("deep").checked, remote:byId("remote").checked, demo:byId("demo").checked};
        byId("remote").checked = false;
        describe();
        await run(message);
        return;
    }
    await run({op:link ? "history" : "search", value});
};

// RU: Только нажатие запрашивает историю активного адреса.
// EN: Request active address history only on click.
byId("history").onclick = async function history() {
    reset();
    try { const tab = await current(); if (mode !== "local") return; query.value = tab.value; await run({op:"history", value:tab.value}); }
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
        if (mode !== "local" || !tab.secure) throw Error();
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
    const ticket = generation;
    const response = await ask({op:"selection", value:location.hash.slice(1)});
    if (mode !== "local" || ticket !== generation) return;
    if (!response.value) { statusLine.textContent = "Выделите текст повторно."; return; }
    query.value = response.value;
    await run({op:"search", value:response.value});
}
describe();
if (location.hash) selection();
