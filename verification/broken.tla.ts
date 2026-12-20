// Synthetic negative control: forget to mark a ticket as spent.
let granted = false;
let uses = 0;

export function grant() {
  granted = true;
}

export function redeem() {
  if (granted) uses++;
}

export const ticketUsedOnce = () => uses <= 1;
