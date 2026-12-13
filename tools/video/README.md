# The Mobius explainer video

How `Mobius - Explained.mp4` is made. Everything runs on this PC with tools already installed: Node, Microsoft Edge,
and the WASAPI loopback recorder from the SimpleSecurity channel repository. Nothing is downloaded.

| File | Role |
|---|---|
| `script.json` | The narration, one sentence per line, and the slide for each scene |
| `slides.html` | Draws one slide (1920 x 1080) from `script.json`, in the console's visual style |
| `shots.mjs` | Takes the dark-theme console screenshots used on the slides (console must be running) |
| `build-slides.mjs` | Renders every slide to `out/slides/NN.png` with a headless Edge |
| `record.mjs` | Records each line with Edge's natural voice (Andrew) through the headphones route |
| `sessions.cs` | Lists audio sessions per device; used as the recorder's safety gate |
| `routecheck.mjs`, `listen.mjs` | Checks where Edge's audio goes, without playing anything out loud |
| `render.html` | Builds the MP4: slides, crossfades, subtitles, narration; H.264 + AAC at 30 fps |
| `server.mjs` | Serves the repository to the slide and render pages, saves the MP4 into `out/` |

## Steps

```
node tools/video/server.mjs                     # port 5430, keep running
node tools/video/shots.mjs                      # console on 8418 with one closed loop done
node tools/video/build-slides.mjs
node tools/video/record.mjs <edge-audio-pid>    # voice window on CDP 9334, headphones plugged in
# open http://127.0.0.1:5430/tools/video/render.html in a visible Edge window, then call render()
```

## Why the recorder is careful

Edge's online voices must play through an audio device to be captured. The recorder only runs when the
narration window's audio session is on the headphones and nowhere else (checked with `sessions.exe` before every
line), and it cancels speech at once if the headphones disappear. On this PC the loopback capture follows Edge's
own volume slider, so that slider must stay up; the headphones themselves can be off your head.
