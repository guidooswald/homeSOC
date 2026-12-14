import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import "./styles.css";

document.title = `HomeSOC v${__APP_VERSION__} (build ${__BUILD_NUMBER__} · ${__BUILD_HASH__}) — Home Network Security Operations Center`;

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
