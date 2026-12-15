"use strict";

const localTimeFormat = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
const chartClockFormat = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });

function localizeTimes(root) {
  for (const time of root.querySelectorAll("time[datetime]:not([data-countdown])")) {
    const date = new Date(time.dateTime);
    if (!Number.isNaN(date.valueOf())) {
      time.textContent = time.hasAttribute("data-chart-clock") ? chartClockFormat.format(date) : localTimeFormat.format(date);
    }
  }
}

localizeTimes(document);

const profile = document.querySelector(".profile-menu");

if (profile) {
  const closeOutside = (event) => {
    if (profile.open && !profile.contains(event.target)) {
      profile.open = false;
    }
  };
  document.addEventListener("click", closeOutside);
  document.addEventListener("focusin", closeOutside);

  profile.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && profile.open) {
      profile.open = false;
      profile.querySelector("summary").focus();
    }
  });
}
