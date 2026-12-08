import { diagram } from 'crypto-lab-hidden-bit/experiments';

/** Construction diagrams for the lecture-note exercises, drawn fresh in this lab's card style. */

export const xorMacDiagram = diagram(500, 130, 'Each block M_i is encrypted separately under K, and the tag is the XOR of all the results.')
  .text(70, 20, 'M1').line([[70, 26], [70, 40]]).box(35, 40, 70, 30, 'E_K')
  .text(200, 20, 'M2').line([[200, 26], [200, 40]]).box(165, 40, 70, 30, 'E_K')
  .text(330, 20, 'M3 …').line([[330, 26], [330, 40]]).box(295, 40, 70, 30, 'E_K')
  .line([[70, 70], [70, 105], [191, 105]]).xor(200, 105).line([[200, 70], [200, 96]], true)
  .line([[209, 105], [321, 105]]).xor(330, 105).line([[330, 70], [330, 96]]).line([[339, 105], [410, 105]]).text(450, 109, 'T').toString();

export function cbcMacDiagram(label: string, extras: { finalE?: string; lastBlock?: string; caption?: string } = {}): string {
  const d = diagram(560, 140, label)
    .text(80, 20, 'M1').line([[80, 26], [80, 45]]).box(45, 45, 70, 30, 'E_K').line([[115, 60], [171, 60]])
    .text(180, 20, 'M2').line([[180, 26], [180, 51]]).xor(180, 60).line([[189, 60], [215, 60]]).box(215, 45, 70, 30, 'E_K').line([[285, 60], [341, 60]])
    .text(350, 20, extras.lastBlock ?? 'M_m').line([[350, 26], [350, 51]]).xor(350, 60).line([[359, 60], [385, 60]]).box(385, 45, 70, 30, 'E_K');
  if (extras.finalE) d.line([[455, 60], [475, 60]]).box(475, 45, 70, 30, extras.finalE).line([[510, 75], [510, 100]]).text(510, 115, 'T');
  else d.line([[455, 60], [490, 60]]).text(515, 64, 'T');
  if (extras.caption) d.text(280, 132, extras.caption, { dim: true });
  return d.toString();
}

export const prefixShaDiagram = diagram(520, 120, 'The tag is SHA-256 of the secret key K followed by the message x.')
  .box(40, 40, 70, 32, 'K', 'key').text(130, 61, '‖').box(150, 40, 70, 32, 'x').line([[220, 56], [270, 56]])
  .box(270, 38, 110, 36, 'SHA-256').line([[380, 56], [430, 56]]).text(460, 60, 'T')
  .text(260, 105, 'Merkle–Damgård: T is the internal state after the padded input', { dim: true }).toString();

export function cbcEncDiagram(label: string, tail: string, caption: string): string {
  return diagram(560, 150, label)
    .text(40, 110, 'C0 = IV').text(130, 20, 'M1').line([[130, 26], [130, 51]]).line([[70, 60], [121, 60]]).xor(130, 60)
    .line([[130, 69], [130, 85]]).box(95, 85, 70, 30, 'E_K').line([[130, 115], [130, 135]]).text(130, 148, 'C1', { dim: true })
    .line([[165, 100], [250, 100], [250, 69]]).text(250, 20, 'M2 …').line([[250, 26], [250, 51]]).xor(250, 60)
    .line([[259, 60], [280, 60], [280, 85]]).box(245, 85, 70, 30, 'E_K').line([[280, 115], [280, 135]]).text(280, 148, 'C2 …', { dim: true })
    .text(420, 20, tail).line([[420, 26], [420, 51]]).xor(420, 60).line([[315, 100], [400, 100], [400, 69]], false)
    .line([[429, 60], [450, 60], [450, 85]]).box(415, 85, 70, 30, 'E_K').line([[450, 115], [450, 135]]).text(450, 148, 'last block', { dim: true })
    .text(280, 10, caption, { dim: true }).toString();
}

export const dualCounterDiagram = diagram(560, 160, 'Each block M_i is whitened with X_i, encrypted under K, and whitened with X_i again. A checksum block, the XOR of all message blocks, is processed the same way with X_(m+1). X_i is derived from X0 and i under a second key.')
  .text(80, 18, 'M_i').line([[80, 24], [80, 41]]).xor(80, 50).text(30, 54, 'X_i').line([[45, 50], [71, 50]])
  .line([[80, 59], [80, 75]]).box(45, 75, 70, 30, 'E_K').line([[80, 105], [80, 121]]).xor(80, 130).line([[45, 130], [71, 130]]).text(30, 134, 'X_i')
  .line([[89, 130], [150, 130]]).text(170, 134, 'C_i')
  .text(330, 18, 'Σ = M1 ⊕ … ⊕ Mm').line([[330, 24], [330, 41]]).xor(330, 50).line([[270, 50], [321, 50]]).text(250, 54, 'X_{m+1}')
  .line([[330, 59], [330, 75]]).box(295, 75, 70, 30, 'E_K').line([[330, 105], [330, 121]]).xor(330, 130).line([[270, 130], [321, 130]])
  .line([[339, 130], [400, 130]]).text(440, 134, 'C_{m+1}')
  .text(280, 155, 'this lab’s provisional choice: X_i = E_K′(X0 + i), X0 random and sent', { dim: true }).toString();

export const etmDiagram = (label: string, macOver: string, macBox: string): string => diagram(540, 120, label)
  .box(20, 40, 90, 32, 'M').line([[110, 56], [150, 56]]).box(150, 38, 120, 36, 'CBC_K, IV C0').line([[270, 56], [310, 56]])
  .text(360, 60, 'C0 C1 … Cm').line([[360, 70], [360, 90]]).box(300, 90, 120, 26, macBox).line([[420, 103], [460, 103]]).text(490, 107, 'T')
  .text(270, 20, macOver, { dim: true }).toString();
