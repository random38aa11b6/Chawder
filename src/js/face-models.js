/* Loads the face-api models once. The browser only turns faces into 128 numbers; Python does the matching. */
(function () {
'use strict';
const C = window.Chawder;
let loading = null;
C.loadFaceModels = () => loading || (loading = (async () => {
  const fa = window.faceapi;
  try { await fa.tf.setBackend('webgl'); } catch (e) { await fa.tf.setBackend('cpu'); }
  await fa.tf.ready();
  await Promise.all([fa.nets.tinyFaceDetector.loadFromUri('/models'), fa.nets.faceLandmark68Net.loadFromUri('/models'),
    fa.nets.faceRecognitionNet.loadFromUri('/models'), fa.nets.ssdMobilenetv1.loadFromUri('/models')]);
  return fa;
})());
/* For the admin roster: count faces in a photo, describe the face, and make a small JPEG thumbnail of it. */
C.describePhoto = async img => {
  const fa = await C.loadFaceModels();
  const found = await fa.detectAllFaces(img, new fa.SsdMobilenetv1Options({ minConfidence: 0.45 })).withFaceLandmarks().withFaceDescriptors();
  if (found.length !== 1) return { faces_found: found.length };
  const box = found[0].detection.box, pad = Math.max(box.width, box.height) * 0.35;
  const sx = Math.max(0, box.x - pad), sy = Math.max(0, box.y - pad);
  const side = Math.min(img.naturalWidth - sx, img.naturalHeight - sy, Math.max(box.width, box.height) + pad * 2);
  const canvas = document.createElement('canvas'); canvas.width = canvas.height = 256;
  canvas.getContext('2d').drawImage(img, sx, sy, side, side, 0, 0, 256, 256);
  let q = 0.85, data = canvas.toDataURL('image/jpeg', q);
  while (data.length > 80000 && q > 0.4) { q -= 0.1; data = canvas.toDataURL('image/jpeg', q); }
  return { faces_found: 1, descriptor: Array.from(found[0].descriptor), thumbnail_b64: data.split(',')[1] };
};
})();
