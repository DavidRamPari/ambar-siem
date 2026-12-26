/** Takes the browser to a page that is not of the dashboard (S40). */
export function leaveFor(url: string): void {
  window.location.assign(url);
}
