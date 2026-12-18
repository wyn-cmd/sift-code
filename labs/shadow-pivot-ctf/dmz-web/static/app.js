// Northwind Ops Portal frontend helpers.
const routes = {
  health: "/healthz",
  report: "/api/report",
  files: "/files?path=",
  adminPreview: "/admin/preview"
};

async function loadHealth() {
  const response = await fetch(routes.health);
  return response.json();
}
