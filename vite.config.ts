import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Served from https://kushagra161.github.io/packetlens/
export default defineConfig({
  base: "/packetlens/",
  plugins: [react()],
});
