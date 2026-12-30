"use strict";

// RU: Получаем элемент управления по постоянному идентификатору.
// EN: Resolve a control by its stable identifier.
function element(id) {
    return document.getElementById(id);
}

let internet = false;
let pending = null;
const query = element("query");
const remote = element("remote");
const results = element("results");
const message = element("message");

// RU: Ссылку распознаём без преобразования пути и параметров архивного адреса.
// EN: Detect links without rewriting archived paths or query parameters.
function isLink() {
    return /^https?:\/\//i.test(query.value.trim());
}

// RU: Уточняем, кому будет передан запрос, до его отправки.
// EN: Explain where the query will go before submission.
function describe() {
    const link = isLink();
    element("details").hidden = !link;
    element("archive").hidden = internet;
    element("wolf").setAttribute("aria-pressed", String(!internet));
    element("web").setAttribute("aria-pressed", String(internet));
    element("submit").textContent = internet && link ? "Открыть" : "Найти";
    let note = "Фраза остаётся здесь. Поиск по архиву и обновлённым каталогам без перехода в интернет.";
    if (!document.querySelector("#feeds input:checked")) {
        note = "Поиск только в локальном архиве. Каталоги не выбраны.";
    } else if (remote.checked) {
        note = link && element("deep").checked
            ? "Индексаторы увидят URL. Проверка текста выполняется здесь."
            : "Выбранные индексаторы увидят запрос. Поиск по опубликованным фрагментам.";
    }
    if (internet) {
        note = link ? "Откроется текущая страница в интернете." : "Запрос будет передан DuckDuckGo. Сеть FurWolf не опрашивается.";
    }
    element("note").textContent = note;
}

// RU: Смена сети сбрасывает старый ввод, разрешения и незавершённый поиск.
// EN: Switching networks clears previous terms, consent and in-flight search.
function switchMode(event) {
    const next = event.currentTarget.id === "web";
    if (internet === next) return;
    if (pending) pending.abort();
    pending = null;
    internet = next;
    query.value = "";
    element("phrase").value = "";
    element("deep").checked = remote.checked = false;
    element("submit").disabled = false;
    message.textContent = "";
    results.replaceChildren();
    describe();
    query.focus();
}

// RU: Выводим недоверенные строки только как текстовые узлы.
// EN: Render untrusted strings as text nodes only.
function line(parent, tag, value) {
    const child = document.createElement(tag);
    child.textContent = value;
    parent.append(child);
    return child;
}

// RU: Получаем текст по идентификатору снимка без перехода к исходному сайту.
// EN: Request text by capture ID without visiting the archived origin.
function addPreview(card, hit) {
    const button = line(card, "button", "Открыть текст");
    button.type = "button";
    button.className = "preview";
    const panel = document.createElement("section");
    panel.setAttribute("aria-live", "polite");
    card.append(panel);
    // RU: При каждом открытии запрашиваем новый вердикт. Никогда не вставляем разметку.
    // EN: Obtain a fresh verdict on every open. Never inject markup.
    button.addEventListener("click", async function openText() {
        if (panel.childElementCount) {
            panel.replaceChildren();
            button.textContent = "Открыть текст";
            return;
        }
        button.disabled = true;
        button.textContent = "Проверяем…";
        try {
            const response = await fetch("preview", {
                method: "POST", headers: {"Content-Type": "application/json"},
                body: JSON.stringify({ID: hit.id})
            });
            if (!response.ok) throw Error();
            const {Verdict: verdict, Text: text} = await response.json();
            if (verdict.Hash !== hit.objectHash) throw Error();
            const labels = {
                unchecked: "Антивирусная проверка отключена",
                clean: "Известных угроз не обнаружено",
                found: "Обнаружена угроза. Просмотр заблокирован",
                error: "Ошибка сканера. Просмотр заблокирован",
                timeout: "Время проверки истекло. Просмотр заблокирован"
            };
            line(panel, "p", labels[verdict.Status] || "Не проверено");
            if (verdict.Engine) line(panel, "small", verdict.Engine + " · база " + verdict.Database + " · " + new Date(verdict.At).toLocaleString("ru-RU"));
            if (["unchecked", "clean"].includes(verdict.Status)) {
                line(panel, "pre", text || "Не удалось извлечь текст в пределах лимита.");
            }
        } catch {
            line(panel, "p", "Копия недоступна. Повторите поиск и проверьте целостность архива.");
        } finally {
            button.textContent = "Закрыть";
            button.disabled = false;
        }
    });
}

// RU: Отображаем версии, происхождение и непроверенные совпадения отдельно.
// EN: Show revisions, provenance and unchecked candidates separately.
function display(data) {
    const hits = data.Hits || [];
    let status = "Найдено версий — " + hits.length;
    if (data.Incomplete) status += " · Выдача неполная";
    if (data.Unchecked) status += " · Не удалось проверить — " + data.Unchecked.length;
    if (data.Unavailable) status += " · Недоступно каталогов — " + data.Unavailable.length;
    message.textContent = status;
    results.replaceChildren();
    for (const hit of hits) {
        const card = document.createElement("article");
        line(card, "h2", hit.source);
        const state = hit.VerifiedText ? "Хеш текста совпал" : hit.Available ? "Есть местная копия" : "Запись каталога";
        line(card, "small", new Date(hit.capturedAtUTC).toLocaleString("ru-RU") + " · " + state);
        if (hit.Excerpt) line(card, "pre", hit.Excerpt);
        const details = document.createElement("details");
        line(details, "summary", "Сведения о снимке");
        line(details, "p", "SHA-256 · " + hit.objectHash);
        for (const key of hit.Publishers || []) line(details, "p", "Издатель · " + key);
        card.append(details);
        if (hit.Available || hit.VerifiedText) {
            if (hit.size <= 2097152) addPreview(card, hit);
            else line(card, "p", "Для просмотра нужен снимок до 2 МиБ.");
        }
        if (/^https?:\/\//i.test(hit.source)) {
            const versions = line(card, "button", "Проверить версии по этому адресу");
            versions.className = "versions";
            versions.type = "button";
            // RU: Подставляем адрес без открытия сайта и запрашиваем подтверждение кнопкой поиска.
            // EN: Stage a URL without visiting the site, then wait for explicit submission.
            versions.addEventListener("click", function selectVersion() {
                query.value = hit.source;
                element("phrase").value = "";
                element("deep").checked = true;
                remote.checked = false;
                describe();
                query.focus();
            });
        }
        results.append(card);
    }
}

// RU: Интернет открывается только по явной отправке формы в соответствующем режиме.
// EN: Navigate online only upon explicit submission in internet mode.
async function submit(event) {
    event.preventDefault();
    const text = query.value.trim();
    if (!text) return;
    const link = isLink();
    if (internet) {
        try {
            const url = new URL(link ? text : "https://duckduckgo.com/");
            if (!["https:", "http:"].includes(url.protocol) || url.username || url.password) throw Error();
            if (!link) url.searchParams.set("q", text);
            window.location.assign(url.href);
        } catch {
            message.textContent = "Проверьте адрес.";
        }
        return;
    }
    if (pending) pending.abort();
    const request = new AbortController();
    pending = request;
    const topics = [];
    for (const input of document.querySelectorAll("#feeds input:checked")) topics.push(input.value);
    const body = {
        Query: {URL: link ? text : "", Text: link ? element("phrase").value.trim() : text},
        Topics: topics, Remote: remote.checked, Deep: link && element("deep").checked
    };
    message.textContent = "Проверяем версии…";
    results.replaceChildren();
    element("submit").disabled = true;
    try {
        const response = await fetch("search", {
            method: "POST", headers: {"Content-Type": "application/json"},
            body: JSON.stringify(body), signal: request.signal
        });
        if (!response.ok) throw Error(await response.text());
        const data = await response.json();
        if (pending === request) display(data);
    } catch (error) {
        if (pending === request) message.textContent = error.message;
    } finally {
        if (pending === request) {
            pending = null;
            element("submit").disabled = false;
        }
    }
}

// RU: Показываем только настроенные темы и не запрашиваем каталоги до отправки формы.
// EN: Show configured topics only and defer synchronization until form submission.
async function init() {
    element("wolf").addEventListener("click", switchMode);
    element("web").addEventListener("click", switchMode);
    element("form").addEventListener("submit", submit);
    element("form").addEventListener("input", describe);
    describe();
    try {
        const response = await fetch("topics");
        const {topics, demo} = await response.json();
        element("example").hidden = !demo;
        element("example").addEventListener("click", loadExample);
        element("status").textContent = topics.length ? "Темы · " + topics.length : "Локальный профиль";
        element("feeds").hidden = element("consent").hidden = topics.length === 0;
        for (const topic of topics) {
            const input = document.createElement("input");
            input.type = "checkbox";
            input.checked = true;
            input.value = topic;
            const label = document.createElement("label");
            label.append(input, document.createTextNode(topic));
            element("feeds").append(label);
        }
        describe();
    } catch {
        message.textContent = "Не удалось загрузить подписки.";
    }
}
// RU: Демо подставляет адрес и фразу, не запуская поиск без нажатия кнопки.
// EN: Fill the example without automatically submitting it.
function loadExample() {
    query.value = "https://archive.example/lighthouse";
    element("phrase").value = "зелёный огонь";
    element("deep").checked = true;
    describe();
}
init();
