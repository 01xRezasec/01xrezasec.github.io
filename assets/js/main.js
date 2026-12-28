document.addEventListener("DOMContentLoaded", () => {
  // Smooth reveal animation
  const elements = document.querySelectorAll(
    ".project-card, .page-hero"
  );

  if ("IntersectionObserver" in window) {
    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("visible");
            observer.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.12 }
    );

    elements.forEach((element) => {
      element.classList.add("reveal");
      observer.observe(element);
    });
  }

  // Active navigation link
  const currentPage = window.location.pathname.split("/").pop() || "index.html";

  document.querySelectorAll(".nav a").forEach((link) => {
    const linkPage = link.getAttribute("href");

    if (linkPage === currentPage) {
      link.classList.add("active");
    }
  });

  // Current year
  document.querySelectorAll(".site-footer p").forEach((footer) => {
    footer.innerHTML = footer.innerHTML.replace(
      /© \d{4}/,
      `© ${new Date().getFullYear()}`
    );
  });
});
