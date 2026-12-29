import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
import assert from 'node:assert/strict';

// Only in the dedicated film run. CDP may skip static or busy frames.
export async function filmActivity(page) {
  const client = await page.context().newCDPSession(page);
  const frames = [];
  fs.mkdirSync('frames');
  client.on('Page.screencastFrame', ({ data, sessionId, metadata }) => {
    void client.send('Page.screencastFrameAck', { sessionId }).catch(() => {});
    const t = metadata.timestamp;
    if (!Number.isFinite(t) || (frames.length && t - frames.at(-1).time < 0.08)) return;
    const name = String(frames.length).padStart(4, '0') + '.jpg';
    fs.writeFileSync('frames/' + name, Buffer.from(data, 'base64'));
    frames.push({ name, time: t });
  });
  await client.send('Page.startScreencast', { format: 'jpeg', quality: 92, everyNthFrame: 1 });
  return async () => {
    await client.send('Page.stopScreencast');
    const end = Date.now() / 1000;
    assert(frames.length >= 5, 'insufficient frames');
    const list = frames.map(
      ({ name, time }, i) =>
        'file ' + name + '\nduration ' + Math.max(0.01, (frames[i + 1]?.time ?? end) - time).toFixed(4),
    );
    fs.writeFileSync(
      'frames/timed.ffconcat',
      ['ffconcat version 1.0', ...list, 'file ' + frames.at(-1).name, ''].join('\n'),
    );
    execFileSync('ffmpeg', [
      '-v',
      'error',
      '-threads',
      '2',
      '-f',
      'concat',
      '-safe',
      '1',
      '-i',
      'frames/timed.ffconcat',
      '-vf',
      'fps=10,scale=trunc(iw/2)*2:trunc(ih/2)*2',
      '-c:v',
      'libx264',
      '-preset',
      'veryfast',
      '-crf',
      '18',
      '-pix_fmt',
      'yuv420p',
      '-an',
      '-threads',
      '2',
      'activity.mp4',
    ]);
    return {
      frames: frames.length,
      elapsed: end - frames[0].time,
      media: JSON.parse(
        execFileSync('ffprobe', [
          '-v',
          'error',
          '-of',
          'json',
          '-show_entries',
          'stream=codec_name,width,height,nb_frames,duration',
          'activity.mp4',
        ]),
      ),
    };
  };
}
