try {
  if (localStorage.getItem("homesoc.ui.theme") === "bright") {
    document.documentElement.dataset.theme = "bright";
  }
} catch (e) {}
