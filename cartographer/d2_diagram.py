"""Agentic D2 diagram generation with planner → generator → judge loop."""

import os
import shutil
import subprocess
import json

from rich.console import Console

from cartographer.agents import BedrockAgent, PlannerAgent, GeneratorAgent, JudgeAgent

console = Console()


class AgenticDiagramGenerator:
    """Generates architecture diagrams using an agentic loop with D2."""

    def __init__(self, inventory, region="us-east-1",
                 model_id="us.anthropic.claude-haiku-4-5-20251001-v1:0",
                 max_iterations=5):
        self.inventory = inventory
        self.max_iterations = max_iterations

        bedrock = BedrockAgent(region=region, model_id=model_id)
        self.planner = PlannerAgent(bedrock)
        self.generator = GeneratorAgent(bedrock)
        self.judge = JudgeAgent(bedrock)

    def generate(self, output_path):
        """Run the full agentic pipeline: plan → generate → judge → iterate.

        Args:
            output_path: Base path for output (without extension).
                         Produces output_path.svg and output_path.d2.
        """
        d2_path = f"{output_path}.d2"
        svg_path = f"{output_path}.svg"

        # Verify d2 is available
        d2_bin = shutil.which("d2")
        if not d2_bin:
            raise RuntimeError(
                "D2 CLI not found. Install it: curl -fsSL https://d2lang.com/install.sh | sh"
            )

        # Step 1: Plan
        console.print("  [cyan]Planner:[/cyan] Analyzing inventory and designing layout...")
        plan = self.planner.plan(self.inventory)
        console.print(f"  [cyan]Planner:[/cyan] Created plan with {len(plan.get('tiers', []))} tiers, "
                       f"{len(plan.get('edges', []))} edges")

        account_id = self.inventory.get("account_id", "Unknown")
        resource_count = sum(len(r) for r in self.inventory.get("services", {}).values())
        plan_summary = (
            f"AWS account {account_id} with {resource_count} resources across "
            f"{len(self.inventory.get('regions_scanned', []))} region(s)"
        )

        # Step 2: Generate → Render → Judge loop
        feedback = None
        best_score = 0
        best_d2 = None
        best_svg = None

        for iteration in range(1, self.max_iterations + 1):
            # Generate D2 code
            action = "Generating" if iteration == 1 else "Revising"
            console.print(f"  [yellow]Generator:[/yellow] {action} D2 diagram (iteration {iteration}/{self.max_iterations})...")
            d2_code = self.generator.generate(plan, feedback=feedback)

            # Write and render to SVG (no Playwright needed)
            with open(d2_path, "w") as f:
                f.write(d2_code)

            render_ok = self._render_d2(d2_bin, d2_path, svg_path)
            if not render_ok:
                console.print(f"  [red]Render:[/red] D2 render failed, retrying...")
                # Read the d2 file to include in feedback
                feedback = (
                    "The D2 code failed to render. "
                    "Fix the syntax errors. Common D2 issues:\n"
                    "- Do NOT use remote icon URLs (they may be blocked). Use shape: rectangle/hexagon/cylinder/diamond instead.\n"
                    "- Do NOT use stroke-dasharray. Use style.stroke-dash: 5 for dashed lines.\n"
                    "- Unquoted special characters in labels need quotes.\n"
                    "- Ensure all containers are properly closed with }.\n"
                )
                continue

            # Read rendered SVG
            with open(svg_path, "rb") as f:
                svg_bytes = f.read()

            # Convert SVG to PNG for the judge (needs to see an image)
            png_bytes = self._svg_to_png(svg_path)
            if not png_bytes:
                # If conversion fails, skip judging, just accept
                console.print(f"  [yellow]Judge:[/yellow] Skipping (SVG→PNG conversion unavailable)")
                best_d2 = d2_code
                best_svg = svg_bytes
                best_score = 7
                break

            # Judge
            console.print(f"  [green]Judge:[/green] Evaluating diagram...")
            verdict = self.judge.judge(png_bytes, plan_summary=plan_summary)

            score = verdict.get("score", 0)
            passed = verdict.get("pass", False)
            console.print(f"  [green]Judge:[/green] Score {score}/10 — "
                           f"{'PASS' if passed else 'NEEDS WORK'}")

            if verdict.get("strengths"):
                console.print(f"  [dim]  Strengths: {verdict['strengths']}[/dim]")

            # Track best result
            if score > best_score:
                best_score = score
                best_d2 = d2_code
                best_svg = svg_bytes

            if passed:
                console.print(f"  [bold green]Diagram approved on iteration {iteration}[/bold green]")
                break

            feedback = verdict.get("feedback", "")
            if feedback:
                console.print(f"  [dim]  Feedback: {feedback}[/dim]")

        else:
            # Use best result from all iterations
            console.print(f"  [yellow]Max iterations reached. Using best result (score {best_score}/10)[/yellow]")
            if best_d2 and best_d2 != d2_code:
                with open(d2_path, "w") as f:
                    f.write(best_d2)
                self._render_d2(d2_bin, d2_path, svg_path)

        # Render full-resolution PNG from SVG
        png_path = f"{output_path}.png"
        full_res_png = self._svg_to_png(svg_path, max_pixels=0)
        if full_res_png:
            with open(png_path, "wb") as f:
                f.write(full_res_png)
        else:
            shutil.copy2(svg_path, png_path)

    def _render_d2(self, d2_bin, d2_path, output_path):
        """Render a .d2 file to SVG. Returns True on success."""
        try:
            result = subprocess.run(
                [d2_bin, "--layout", "dagre", "--pad", "40", d2_path, output_path],
                capture_output=True,
                text=True,
                timeout=60,
            )
            if result.returncode != 0:
                console.print(f"  [red]D2 error:[/red] {result.stderr[:500]}")
                return False
            return True
        except subprocess.TimeoutExpired:
            console.print("  [red]D2 render timed out[/red]")
            return False

    def _svg_to_png(self, svg_path, max_pixels=4000):
        """Convert SVG to PNG bytes. max_pixels=0 renders at native resolution. Returns bytes or None."""
        png_path = svg_path.replace(".svg", ".tmp.png")
        try:
            cmd = ["rsvg-convert", "-o", png_path]
            if max_pixels > 0:
                cmd += ["--width", str(max_pixels), "--keep-aspect-ratio"]
            cmd.append(svg_path)
            result = subprocess.run(cmd, capture_output=True, timeout=30)
            if result.returncode == 0:
                with open(png_path, "rb") as f:
                    data = f.read()
                os.unlink(png_path)
                return data
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        try:
            import cairosvg
            kwargs = {"url": svg_path}
            if max_pixels > 0:
                kwargs["output_width"] = max_pixels
            return cairosvg.svg2png(**kwargs)
        except (ImportError, Exception):
            pass

        return None
