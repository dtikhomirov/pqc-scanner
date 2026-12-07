document.addEventListener("DOMContentLoaded", () => {
  if (typeof mermaid === "undefined") {
    return;
  }

  const diagrams = document.querySelectorAll("pre.mermaid");
  diagrams.forEach((diagram) => {
    diagram.textContent = diagram.textContent.trim();
  });
  mermaid.initialize({ startOnLoad: false, securityLevel: "strict" });
  mermaid.run({ nodes: diagrams }).catch((error) => console.error("Mermaid rendering failed", error));
});
