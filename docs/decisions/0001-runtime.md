# 0001. Rust and TypeScript in one repository

Axum and Tokio serve the Rust API. SQLx applies versioned migrations to PostgreSQL before the listener starts. A single application image serves the built Vite app and API on the same origin. Cargo and pnpm lock their dependencies independently.

Rust owns the OpenAPI schema. The web client uses types generated from that schema, and CI checks both generated files for drift. The web bundle includes its runtime assets so a self-hosted installation needs only the app and database at runtime.

Keep evidence formats versioned and documented independently of HTTP and database schemas. Share Rust validation code if an offline verifier becomes a separate executable.
