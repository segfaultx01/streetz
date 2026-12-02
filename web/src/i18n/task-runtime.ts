import type { TFunction } from "i18next";

import { localizedError } from "./errors";
import { scheduleRuntimeText } from "./schedule-runtime";

const messages: Record<string, string> = {
  "Request body is too large": "taskUI.runtime.requestTooLarge",
  "Task name is required": "taskUI.runtime.nameRequired",
  "This task is being deleted and cannot be controlled": "taskUI.runtime.deleting",
  "Finished tasks cannot be paused": "taskUI.runtime.terminalPause",
  "Task is already paused": "taskUI.runtime.alreadyPaused",
  "Worker count cannot be negative": "taskUI.runtime.workerNegative",
  "A template with this name already exists": "taskUI.runtime.templateExists",
  "This task already has an archive or delete operation in progress": "taskUI.runtime.archiveBusy",
  "This task still has active Agents. Pause it before trying to archive again.": "taskUI.runtime.agentsRunning",
  "Task exploration history changed while the archive snapshot was being created": "taskUI.runtime.snapshotChanged",
  "Archive package path is empty": "taskUI.runtime.emptyArchivePath",
  "Archive package path is outside the managed directory": "taskUI.runtime.archivePathOutside",
  "Invalid archive ID": "taskUI.runtime.invalidArchiveId",
  "Archive not found": "taskUI.runtime.archiveNotFound",
  "Invalid task ID": "taskUI.runtime.invalidTaskId",
  "Task IDs are required": "taskUI.runtime.taskIdsRequired",
  "Process up to 100 tasks at a time": "taskUI.runtime.taskBatchLimit",
  "Archive IDs are required": "taskUI.runtime.archiveIdsRequired",
  "Process up to 100 archives at a time": "taskUI.runtime.archiveBatchLimit",
  "Category name is required": "taskUI.runtime.categoryRequired",
  "A category with this name already exists": "taskUI.runtime.categoryExists",
  "Invalid task category ID": "taskUI.runtime.invalidCategoryId",
  "Rule action must be block or allow": "taskUI.runtime.invalidRuleAction",
};
const patterns: [RegExp, string][] = [
  [/^Task name must be (\d+) characters or fewer$/, "taskUI.runtime.nameLimit"],
  [/^Notes must be (\d+) characters or fewer$/, "taskUI.runtime.remarkLimit"],
  [/^Worker count must be (\d+) or fewer$/, "taskUI.runtime.workerLimit"],
  [/^Select between 1 and (\d+) task IDs$/, "taskUI.runtime.taskIdCount"],
];
export function taskError(error: unknown, translate: TFunction): string {
  const value = scheduleRuntimeText(localizedError(error, translate), translate);
  if (messages[value]) return translate(messages[value]);
  for (const [pattern, key] of patterns) {
    const match = pattern.exec(value);
    if (match) return translate(key, { limit: match[1] });
  }
  return value;
}
