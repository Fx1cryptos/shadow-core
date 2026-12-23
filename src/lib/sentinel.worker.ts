import { summarize } from './sentinel';
self.onmessage = ({data}) => self.postMessage(summarize(data));
