/*
 * Adapted from Artex KO Plus web/src/components/ui/card.tsx at 556495c.
 * Studio Admin (c) 2024 Mohammed Arham Khan and shadcn/ui (c) 2023 shadcn.
 * MIT notices in web/licenses/. Adapted on 2026-11-26.
 */

function Card(props) {
  return <div data-slot="card" {...props} />;
}

function CardHeader(props) {
  return <div data-slot="card-header" {...props} />;
}

function CardTitle(props) {
  return <h2 data-slot="card-title" {...props} />;
}

function CardDescription(props) {
  return <p data-slot="card-description" {...props} />;
}

function CardContent(props) {
  return <div data-slot="card-content" {...props} />;
}

export { Card, CardHeader, CardTitle, CardDescription, CardContent };
