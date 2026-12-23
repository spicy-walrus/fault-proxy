/** Each icon's inside, on a square of 24, from the design page. Only these are ever drawn as markup. */
export const ICONS = {
  copy: '<rect x="9" y="9" width="11" height="11" rx="2.5"/><path d="M5 15H4.500A1.500 1.500 0 0 1 3 13.500v-9A1.500 1.500 0 0 1 4.500 3h9A1.500 1.500 0 0 1 15 4.500V5"/>',
  check: '<path d="M4.500 12.500 10 18 20 6.500"/>',
  undo: '<path d="M4 5v5.500h5.500"/><path d="M4.600 10.500A8.300 8.300 0 1 1 4 15"/>',
  again: '<path d="M20 5v5.500h-5.500"/><path d="M19.400 10.500A8.300 8.300 0 1 0 20 15"/>',
  bolt: '<path d="M13.500 2.500 5 13.500h6L10 21.500l9-11.500h-6.200Z"/>',
  pen: '<path d="M4 20l1-4.500L16.200 4.300a2 2 0 0 1 2.800 0l.700.700a2 2 0 0 1 0 2.800L8.500 19 4 20Z"/>',
  pause: '<path d="M8.500 5v14M15.500 5v14"/>',
  play: '<path d="M7.500 5v14l11-7Z"/>',
  x: '<path d="M6 6l12 12M18 6 6 18"/>',
  ticket: '<path d="M4 7h16v3.500a1.800 1.800 0 0 0 0 3.500V17.500H4V14a1.800 1.800 0 0 0 0-3.500Z"/><path d="M14 7v10.500" stroke-dasharray="1.500 3"/>',
  sim: '<rect x="7" y="2.500" width="10" height="19" rx="2.500"/><path d="M10.500 5h3"/><path d="M2.500 8v8M21.500 8v8"/>',
  emu: '<rect x="6" y="8" width="12" height="13" rx="2.500"/><path d="M8.500 5.500 7 3M15.500 5.500 17 3M7 8a5 5 0 0 1 10 0"/><path d="M10 13h.01M14 13h.01"/>',
  web: '<rect x="2.500" y="4" width="19" height="16" rx="2.500"/><path d="M2.500 9h19M6 6.500h.01M9 6.500h.01"/>',
  cloud: '<path d="M7 18.500a4.500 4.500 0 0 1-.500-8.970A6 6 0 0 1 18 8.500a5 5 0 0 1-.500 10Z"/><rect x="9.500" y="11.500" width="5" height="9.500" rx="1.300" fill="var(--panel)"/>',
  apple: '<rect x="6.500" y="2.500" width="11" height="19" rx="2.800"/><path d="M10.500 5.300h3M10.500 18.800h3"/>',
  droid: '<rect x="6.500" y="2.500" width="11" height="19" rx="2"/><path d="M12 5.300h.01M9.500 18.800h.01M12 18.800h.01M14.500 18.800h.01"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  minus: '<path d="M5 12h14"/>',
  fold: '<path d="M14.5 6l-6 6 6 6"/>',
  unfold: '<path d="M9.5 6l6 6-6 6"/>',
  back: '<path d="M10.5 5.5 4 12l6.5 6.5M4.500 12H20"/>',
  wait: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7v5l3.5 2"/>',
  warn: '<path d="M12 3.500 21.500 20h-19ZM12 10v4.500M12 17.300v.1"/>',
};

export type IconName = keyof typeof ICONS;
