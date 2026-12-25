import { invoke } from "@tauri-apps/api/core";
import { mount } from "svelte";
import App from "./App.svelte";
import "./look.css";
import { wear, type Look } from "./look.ts";

// Asked before anything is drawn, so that no other mood flashes up. Without an answer the first of each is worn.
void invoke<Look>("look_kept").then(wear, () => {}).then(() => mount(App, { target: document.body }));
