// RU: Моделируем вкладки для проверки границы между интерфейсом и Native Messaging.
// EN: Model tabs to test the boundary between the UI and Native Messaging.
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import vm from "node:vm";

// RU: Загружаем исходники относительно теста независимо от текущего каталога.
// EN: Resolve project files relative to this test, independent of the working directory.
function read(path) {
    return readFileSync(new URL("../" + path, import.meta.url), "utf8");
}
const manifest = JSON.parse(read("extension/manifest.json"));
const host = JSON.parse(read("native/host.json.in"));
assert.deepEqual(host.allowed_extensions, [manifest.browser_specific_settings.gecko.id]);
assert.deepEqual(manifest.permissions, ["activeTab", "contextMenus", "nativeMessaging"]);
assert.equal(manifest.incognito, "not_allowed");

const elements = new Map();
const sent = [];
let tab = {id:4, url:"https://archive.example/news", cookie:"private"};
const document = {
    // RU: Подставляем только нужные поля интерфейса. EN: Stub only required UI fields.
    getElementById(id) {
        if (!elements.has(id)) elements.set(id, {
            // RU: В тесте нет карточек. EN: This test has no result cards.
            replaceChildren() {}
        });
        return elements.get(id);
    }
};
const browser = {
    tabs: {
        // RU: Допускаем только запрос активной вкладки. EN: Permit active-tab queries only.
        async query(filter) {
            assert.equal(filter.currentWindow && filter.active, true);
            return [tab];
        }
    },
    runtime: {
        // RU: Записываем каждое исходящее сообщение. EN: Record every outbound message.
        async sendMessage(message) {
            sent.push(JSON.parse(JSON.stringify(message)));
            return {};
        }
    }
};
vm.runInNewContext(read("extension/popup.js"), {browser, document, location:{hash:""}, URL});
assert.equal(sent.length, 0);
await elements.get("save").onclick();
assert.equal(sent.length, 0);
elements.get("rights").checked = true;
tab = {...tab, url:"https://archive.example/changed"};
await elements.get("accept").onclick();
assert.equal(sent.length, 0);
tab.incognito = true;
await elements.get("history").onclick();
assert.equal(sent.length, 0);
tab.incognito = false;
await elements.get("history").onclick();
await elements.get("save").onclick();
elements.get("rights").checked = true;
await elements.get("accept").onclick();
assert.deepEqual(sent, [
    {op:"history",value:tab.url},
    {op:"save",value:tab.url,origin:"https://archive.example",consent:true}
]);
console.log("Firefox messages and consent OK");
