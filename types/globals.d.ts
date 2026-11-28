import ForceGraphModule from './force-graph';
import * as d3Force from './d3-force';

export { default } from './force-graph';
export * from './force-graph';

declare global {
  const ForceGraph: typeof ForceGraphModule;
  type ForceGraph<N = any, L = any> = ForceGraphModule<N, L>;
  const d3: typeof d3Force;
}