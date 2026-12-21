(() => {
  const motionPreference = window.matchMedia("(prefers-reduced-motion: reduce)");
  if (motionPreference.matches || !("IntersectionObserver" in window) ||
      typeof Element.prototype.animate !== "function") {
    return;
  }

  const observer = new IntersectionObserver((entries) => {
    for (const { isIntersecting, target } of entries) {
      if (!isIntersecting) continue;

      observer.unobserve(target);
      if (motionPreference.matches || target.contains(document.activeElement)) continue;

      target.animate(
        [{ opacity: 0.45, transform: "translateY(12px)" },
         { opacity: 1, transform: "translateY(0)" }],
        { duration: 420, easing: "cubic-bezier(0.2, 0.65, 0.3, 1)" }
      );
    }
  }, { rootMargin: "0px 0px -48px 0px" });

  for (const section of document.querySelectorAll("main > .section")) {
    if (section.getBoundingClientRect().top >= window.innerHeight) {
      observer.observe(section);
    }
  }
})();
