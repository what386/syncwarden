"use strict";

const timeline = document.querySelector(".health-timeline");
const segments = Array.from(timeline.querySelectorAll(".health-segment"));

function selectSegment(segment) {
  const previous = timeline.querySelector('[aria-pressed="true"]');
  previous.setAttribute("aria-pressed", "false");
  previous.tabIndex = -1;
  document.getElementById(previous.getAttribute("aria-controls")).hidden = true;

  segment.setAttribute("aria-pressed", "true");
  segment.tabIndex = 0;
  document.getElementById(segment.getAttribute("aria-controls")).hidden = false;
}

timeline.addEventListener("click", (event) => {
  const segment = event.target.closest(".health-segment");
  if (segment) selectSegment(segment);
});

timeline.addEventListener("keydown", (event) => {
  const index = segments.indexOf(event.target);
  const destination = {
    ArrowLeft: index - 1,
    ArrowRight: index + 1,
    Home: 0,
    End: segments.length - 1,
  }[event.key];
  if (index < 0 || destination === undefined) return;
  event.preventDefault();
  const next = segments[Math.min(Math.max(destination, 0), segments.length - 1)];
  selectSegment(next);
  next.focus();
});
