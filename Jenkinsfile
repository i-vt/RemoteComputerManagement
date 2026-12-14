// Jenkinsfile - Two-tier CI for RCM.
//
// Quick Gate (every build, no parameters):
//   Lint (advisory) + unit tests + windows cross-check + host string audit
//   when agent binaries already exist. Fast; fails the build on red.
//   Manual "Build Now" runs get ONLY this tier (full stages need the
//   branch/timer conditions below).
//
// Full tier (main branch builds and nightly timer builds):
//   Server Release Build -> Integration & Pivot -> Security Audit.
//
// Optional tier (operator-provided hardware):
//   Windows Smoke (optional) - runs only when WINDOWS_SMOKE_HOST is set.
pipeline {
  agent any
  options { timestamps(); disableConcurrentBuilds() }
  triggers { cron('H 2 * * *') }   // nightly full run incl. integration
  stages {
    stage('Quick Gate') {
      // Always runs. Any red step fails the build (default sh behaviour).
      steps {
        // Upstream isn't rustfmt/clippy-enforced; tests are the project's gate.
        sh 'cargo clippy --all-targets || echo "clippy: warnings present (advisory)"'
        sh './run_tests.sh'   // unit tests only (fast, no server needed)
        sh 'tools/check-windows-cross.sh'
        // Panel/CLI drift gate: every builder Cli flag must be wired into
        // the Builder page (tools/check_panel_builder_options.js). Skipped
        // when the agent has no node - the check is pure JS, no framework.
        sh 'if command -v node >/dev/null 2>&1; then node tools/check_panel_builder_options.js; else echo "NOTE: node not installed; panel builder drift check skipped"; fi'
        // Panel UX gate: no bare alert() calls anywhere under panel/ -
        // operator messages must use window.Modal.alert / Notify.toast.
        sh 'if command -v node >/dev/null 2>&1; then node tools/check_no_alert.js; else echo "NOTE: node not installed; panel alert check skipped"; fi'
        // Host string audit: only when host-built windows agent binaries
        // exist. The in-server builder has no --ci-profile fast flag in this
        // tree, so the quick gate does not build an agent (too slow for a
        // gate); the Docker audit stage inside the integration image build
        // covers the full tier.
        sh '''
          REL=target/x86_64-pc-windows-gnu/release
          if ls "$REL"/client*.exe "$REL"/stager.exe >/dev/null 2>&1; then
            tools/string_audit.sh "$REL"/client*.exe "$REL"/stager.exe
          else
            echo "NOTE: no host-built windows agent binaries; string audit skipped (quick gate)"
          fi
        '''
      }
    }
    stage('Server Release Build') {
      when { anyOf { branch 'main'; triggeredBy 'TimerTrigger' } }
      steps {
        sh 'cargo build --release --bin server'
        sh 'sha256sum target/release/server > server.sha256'
      }
      post {
        success {
          archiveArtifacts artifacts: 'target/release/server,server.sha256',
                           fingerprint: true
        }
      }
    }
    stage('Integration & Pivot') {
      when { anyOf { branch 'main'; triggeredBy 'TimerTrigger' } }
      steps {
        sh './run_tests.sh --integration'
        sh './run_tests.sh --all --pivot'
      }
    }
    stage('Security Audit') {
      when { anyOf { branch 'main'; triggeredBy 'TimerTrigger' } }
      steps { sh 'cargo audit' }
    }
    stage('Windows Smoke (optional)') {
      // OPTIONAL stage. To enable it, set WINDOWS_SMOKE_HOST (plus
      // WINDOWS_SMOKE_USER and WINDOWS_SMOKE_PASSWORD) as environment
      // variables on a Jenkins controller/job that can reach a Windows
      // test box (OpenSSH server, cmd default shell). When
      // WINDOWS_SMOKE_HOST is unset the stage is skipped entirely.
      //
      // The stage must NEVER mark the overall build UNSTABLE or FAILURE
      // by itself: catchError keeps the build result SUCCESS while still
      // turning this stage red in the UI when the smoke flow fails on a
      // provided box. Missing preconditions make the script print
      // "WINDOWS SMOKE SKIPPED: <reason>" and exit 0 instead.
      // See docs/testing.md, section "Windows Smoke (optional)".
      when {
        expression { env.WINDOWS_SMOKE_HOST != null && env.WINDOWS_SMOKE_HOST != "" }
      }
      steps {
        catchError(buildResult: 'SUCCESS', stageResult: 'FAILURE') {
          sh './tools/windows_smoke.sh'
        }
      }
      post {
        failure { echo 'Windows smoke failed (optional stage - see log)' }
      }
    }
  }
  post {
    always {
      sh './tools/disk-hygiene.sh --yes || true'
      sh 'docker volume ls -q | grep -E "rcm-(integration|unit-tests)" | xargs -r docker volume rm -f 2>/dev/null || true'
    }
  }
}
