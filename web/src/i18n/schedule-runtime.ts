import type { TFunction } from "i18next";

const messages: Record<string, string> = {
  "Invalid schedule ID": "schedule.runtime.invalidId",
  "Schedule not found": "schedule.runtime.notFound",
  "Could not start schedule": "schedule.runtime.cannotStart",
  "Schedule name is required": "schedule.runtime.nameRequired",
  "Choose Beijing time or the system time zone": "schedule.runtime.timezoneRequired",
  "Choose a one-time or weekly schedule": "schedule.runtime.ruleRequired",
  "Invalid start time. Use HH:MM": "schedule.runtime.startTimeInvalid",
  "Invalid end time. Use HH:MM": "schedule.runtime.endTimeInvalid",
  "Invalid start date": "schedule.runtime.startDateInvalid",
  "Invalid end date": "schedule.runtime.endDateInvalid",
  "End date cannot be before start date": "schedule.runtime.endDateBeforeStart",
  "End time must be after start time on the same day": "schedule.runtime.endTimeBeforeStart",
  "Choose each weekday at most once, from Monday to Sunday": "schedule.runtime.weekdaysInvalid",
  "Select at least one weekday": "schedule.runtime.weekdaysRequired",
  "Linked task IDs are invalid or duplicated": "schedule.runtime.taskIdsInvalid",
  "Select up to 100 tasks": "schedule.runtime.tooManyTasks",
  "Invalid task ID": "schedule.runtime.taskIdInvalid",
  "Manually started immediately": "schedule.runtime.manualRun",
  "Could not read task state": "schedule.runtime.stateFailed",
  "Manual pause takes priority": "schedule.runtime.manualPause",
  "Run now": "schedule.runtime.runNow",
  "Run now (explicitly resume manually paused tasks)": "schedule.runtime.forceResume",
  "Scheduled window": "schedule.runtime.window",
};
const taskMessages: [RegExp, string][] = [
  [/^Task #(\d+) not found$/, "schedule.runtime.taskNotFound"],
  [/^Task #(\d+) does not exist$/, "schedule.runtime.taskMissing"],
  [/^Task #(\d+) has ended and cannot run immediately$/, "schedule.runtime.taskEnded"],
  [/^Could not read the state of task #(\d+)$/, "schedule.runtime.taskStateFailed"],
  [/^Task #(\d+) was paused manually and cannot be resumed by the schedule$/, "schedule.runtime.taskManualPause"],
];
export function scheduleRuntimeText(value: string, translate: TFunction): string {
  const key = messages[value];
  if (key) return translate(key);
  for (const [pattern, message] of taskMessages) {
    const match = pattern.exec(value);
    if (match) return translate(message, { id: match[1] });
  }
  if (value.includes("; ") && value.startsWith("Task #"))
    return value
      .split("; ")
      .map((part) => scheduleRuntimeText(part, translate))
      .join("; ");
  const taskError = /^Task #(\d+):\s*([\s\S]*)$/.exec(value);
  if (taskError)
    return translate("schedule.runtime.taskError", {
      id: taskError[1],
      message: scheduleRuntimeText(taskError[2], translate),
    });
  return value;
}
