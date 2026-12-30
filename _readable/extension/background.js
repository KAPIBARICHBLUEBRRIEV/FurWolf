"use strict";
const selections = new Map();
const page = browser.runtime.getURL("popup.html");

browser.contextMenus.create({
    id: "furwolf-search",
    title: "Найти выделение в FurWolf",
    contexts: ["selection"]
});

// RU: Передаём только выделение по явной команде. В адресе вкладки остаётся одноразовый номер.
// EN: Transfer only explicitly selected text. The results tab URL holds a single-use token.
browser.contextMenus.onClicked.addListener(async function selected(info, tab) {
    if (info.menuItemId !== "furwolf-search" || !tab || tab.incognito || !info.selectionText) return;
    const key = crypto.randomUUID();
    selections.set(key, info.selectionText.slice(0, 1024));
    // RU: Удаляем невостребованный текст даже при сбое открытия вкладки.
    // EN: Drop unused text even if tab creation fails.
    setTimeout(function expire() { selections.delete(key); }, 15000);
    await browser.tabs.create({url: page + "#" + key});
});

// RU: Обслуживаем только собственный интерфейс и фиксированный набор сообщений.
// EN: Serve only the extension UI and a fixed set of messages.
browser.runtime.onMessage.addListener(async function route(message, sender) {
    if (sender.id !== browser.runtime.id || sender.url.split("#")[0] !== page || sender.tab?.incognito) return;
    if (message.op === "selection") {
        const value = selections.get(message.value);
        selections.delete(message.value);
        return {value};
    }
    if (!["search", "history", "open", "save"].includes(message.op)) return;
    return browser.runtime.sendNativeMessage("furwolf.archive", message);
});
